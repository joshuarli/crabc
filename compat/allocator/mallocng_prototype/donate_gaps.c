#include <elf.h>
#include <stddef.h>
#include <stdint.h>

#define HIDDEN __attribute__((visibility("hidden")))
#define PAGE_SIZE 4096UL
#define PAGE_MASK (PAGE_SIZE - 1)

struct program_header_info {
    uintptr_t base;
    const char *name;
    const Elf64_Phdr *headers;
    uint16_t count;
};

struct image_selection {
    const Elf64_Phdr *main_headers;
    uintptr_t interpreter_base;
};

enum { GAP_BEFORE = 1, GAP_AFTER = 2 };

struct segment_gaps {
    uintptr_t page_start, start;
    uintptr_t end, page_end;
    const Elf64_Phdr *owner;
    unsigned available;
};

extern int __crabc_x86_64_runtime_iterate(int (*)(struct program_header_info *, size_t, void *), void *);
HIDDEN void __malloc_donate(char *, char *);

static int add(uintptr_t a, uintptr_t b, uintptr_t *sum)
{
    return !__builtin_add_overflow(a, b, sum);
}

static int round_up(uintptr_t value, uintptr_t *rounded)
{
    uintptr_t sum;
    if (!add(value, PAGE_MASK, &sum)) return 0;
    *rounded = sum & ~PAGE_MASK;
    return 1;
}

static int overlaps(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d)
{
    return a < d && c < b;
}

static int check_gaps(struct program_header_info *info, size_t size, void *argument)
{
    struct segment_gaps *gaps = argument;
    if (size < offsetof(struct program_header_info, count) + sizeof info->count || !info->headers) return 1;
    for (size_t i = 0; i < info->count; i++) {
        const Elf64_Phdr *header = &info->headers[i];
        if (header == gaps->owner || !header->p_memsz) continue;
        uintptr_t start, end;
        if (!add(info->base, header->p_vaddr, &start) || !add(start, header->p_memsz, &end)) return 1;
        if (header->p_type == PT_LOAD || header->p_type == PT_GNU_RELRO) {
            start &= ~PAGE_MASK;
            if (!round_up(end, &end)) return 1;
        }
        if (overlaps(gaps->page_start, gaps->start, start, end)) gaps->available &= ~GAP_BEFORE;
        if (overlaps(gaps->end, gaps->page_end, start, end)) gaps->available &= ~GAP_AFTER;
        if (!gaps->available) return 1;
    }
    return 0;
}

static void donate_edges(uintptr_t start, uintptr_t end, uintptr_t page_end, const Elf64_Phdr *owner)
{
    uintptr_t page_start = start & ~PAGE_MASK;
    unsigned available = (page_start < start ? GAP_BEFORE : 0) | (end < page_end ? GAP_AFTER : 0);
    if (!available) return;
    struct segment_gaps gaps = { page_start, start, end, page_end, owner, available };
    if (__crabc_x86_64_runtime_iterate(check_gaps, &gaps)) return;
    if (gaps.available & GAP_BEFORE) __malloc_donate((char *)page_start, (char *)start);
    if (gaps.available & GAP_AFTER) __malloc_donate((char *)end, (char *)page_end);
}

static int donate_image(struct program_header_info *info, size_t size, void *argument)
{
    const struct image_selection *selection = argument;
    if (size < offsetof(struct program_header_info, count) + sizeof info->count || !info->headers) return 1;
    int main_image = info->headers == selection->main_headers;
    int interpreter = info->base == selection->interpreter_base;
    if (!main_image && !interpreter) return 0;
    for (size_t i = 0; i < info->count; i++) {
        const Elf64_Phdr *header = &info->headers[i];
        if (header->p_type != PT_LOAD || (header->p_flags & (PF_R | PF_W | PF_X)) != (PF_R | PF_W) || !header->p_memsz) continue;
        uintptr_t start, end, page_end;
        if (!add(info->base, header->p_vaddr, &start) || !add(start, header->p_memsz, &end) || !round_up(end, &page_end)) return 1;
        donate_edges(start, end, page_end, header);
    }
    return 0;
}

HIDDEN void __crabc_mallocng_donate_gaps(const uintptr_t *auxv)
{
    struct image_selection selection = { 0, 0 };
    uintptr_t page_size = 0;
    for (; auxv && auxv[0]; auxv += 2) {
        if (auxv[0] == AT_PHDR) selection.main_headers = (const Elf64_Phdr *)auxv[1];
        if (auxv[0] == AT_BASE) selection.interpreter_base = auxv[1];
        if (auxv[0] == AT_PAGESZ) page_size = auxv[1];
    }
    if (!selection.main_headers || !selection.interpreter_base || page_size != PAGE_SIZE) return;
    __crabc_x86_64_runtime_iterate(donate_image, &selection);
}
