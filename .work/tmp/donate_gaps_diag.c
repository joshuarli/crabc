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

struct candidate {
    uintptr_t begin;
    uintptr_t end;
    const Elf64_Phdr *owner;
    int blocked;
};

extern int __crabc_x86_64_runtime_iterate(int (*)(struct program_header_info *, size_t, void *), void *);
HIDDEN void __malloc_donate(char *, char *);

static void record(uintptr_t tag, uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) {
    uintptr_t words[5] = {tag,a,b,c,d};
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(1L), "D"(2L), "S"(words), "d"(sizeof words) : "rcx", "r11", "memory");
}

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

static int check_candidate(struct program_header_info *info, size_t size, void *argument)
{
    struct candidate *candidate = argument;
    if (size < offsetof(struct program_header_info, count) + sizeof info->count || !info->headers) {
        candidate->blocked = 1;
        return 1;
    }
    for (size_t i = 0; i < info->count; i++) {
        const Elf64_Phdr *header = &info->headers[i];
        if (header == candidate->owner || !header->p_memsz) continue;
        uintptr_t start, end;
        if (!add(info->base, header->p_vaddr, &start) || !add(start, header->p_memsz, &end)) {
            candidate->blocked = 1;
            return 1;
        }
        if (header->p_type == PT_LOAD || header->p_type == PT_GNU_RELRO) {
            start &= ~PAGE_MASK;
            if (!round_up(end, &end)) { candidate->blocked = 1; return 1; }
        }
        if (overlaps(candidate->begin, candidate->end, start, end)) {
            record(4,header->p_type,start,end,info->base);
            candidate->blocked = 1;
            return 1;
        }
    }
    return 0;
}

static void donate(uintptr_t begin, uintptr_t end, const Elf64_Phdr *owner)
{
    if (begin >= end) return;
    struct candidate candidate = { begin, end, owner, 0 };
    int result = __crabc_x86_64_runtime_iterate(check_candidate, &candidate);
    record(3,begin,end,result,candidate.blocked);
    if (!result && !candidate.blocked) __malloc_donate((char *)begin, (char *)end);
}

static int donate_image(struct program_header_info *info, size_t size, void *argument)
{
    const struct image_selection *selection = argument;
    if (size < offsetof(struct program_header_info, count) + sizeof info->count || !info->headers) return 1;
    int main_image = info->headers == selection->main_headers;
    int interpreter = info->base == selection->interpreter_base;
    record(2,info->base,(uintptr_t)info->headers,main_image,interpreter);
    if (!main_image && !interpreter) return 0;
    for (size_t i = 0; i < info->count; i++) {
        const Elf64_Phdr *header = &info->headers[i];
        if (header->p_type != PT_LOAD || (header->p_flags & (PF_R | PF_W | PF_X)) != (PF_R | PF_W) || !header->p_memsz) continue;
        uintptr_t start, end, page_end;
        if (!add(info->base, header->p_vaddr, &start) || !add(start, header->p_memsz, &end) || !round_up(end, &page_end)) return 1;
        donate(start & ~PAGE_MASK, start, header);
        donate(end, page_end, header);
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
    record(1,(uintptr_t)selection.main_headers,selection.interpreter_base,page_size,0);
    if (!selection.main_headers || !selection.interpreter_base || page_size != PAGE_SIZE) return;
    __crabc_x86_64_runtime_iterate(donate_image, &selection);
}
