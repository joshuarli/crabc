#include <elf.h>
#include <stdint.h>
#include <stddef.h>

struct program_header_info {
    uintptr_t base;
    const char *name;
    const Elf64_Phdr *headers;
    uint16_t count;
};

void __crabc_mallocng_donate_gaps(const uintptr_t *);

static _Alignas(4096) unsigned char image[3 * 4096];
static Elf64_Phdr main_headers[2];
static Elf64_Phdr interpreter_headers[2];
static Elf64_Phdr other_headers[1];
static struct program_header_info objects[3];
static uintptr_t ranges[8][2];
static size_t donated;

int __crabc_x86_64_runtime_iterate(int (*callback)(struct program_header_info *, size_t, void *), void *data)
{
    for (size_t i = 0; i < 3; i++) {
        int result = callback(&objects[i], sizeof objects[i], data);
        if (result) return result;
    }
    return 0;
}

void __malloc_donate(char *start, char *end)
{
    if (donated >= 8) __builtin_trap();
    ranges[donated][0] = (uintptr_t)start;
    ranges[donated++][1] = (uintptr_t)end;
}

int main(void)
{
    uintptr_t base = (uintptr_t)image;
    main_headers[0] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R | PF_W, .p_vaddr = 0x180, .p_memsz = 0x580 };
    interpreter_headers[0] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R | PF_W, .p_vaddr = 0x1100, .p_memsz = 0x600 };
    objects[0] = (struct program_header_info){ base, "main", main_headers, 2 };
    objects[1] = (struct program_header_info){ base + 0x1000, "interpreter", interpreter_headers, 2 };
    interpreter_headers[0].p_vaddr -= 0x1000;
    objects[2] = (struct program_header_info){ base, "other", other_headers, 1 };
    uintptr_t auxv[] = { AT_PHDR, (uintptr_t)main_headers, AT_BASE, base + 0x1000, AT_PAGESZ, 4096, AT_NULL, 0 };
    __crabc_mallocng_donate_gaps(auxv);
    if (donated != 4 || ranges[0][0] != base || ranges[0][1] != base + 0x180 ||
        ranges[1][0] != base + 0x700 || ranges[1][1] != base + 0x1000 ||
        ranges[2][0] != base + 0x1000 || ranges[2][1] != base + 0x1100 ||
        ranges[3][0] != base + 0x1700 || ranges[3][1] != base + 0x2000) return 1;

    donated = 0;
    other_headers[0] = (Elf64_Phdr){ .p_type = PT_NOTE, .p_vaddr = 0x80, .p_memsz = 0x20 };
    __crabc_mallocng_donate_gaps(auxv);
    if (donated != 3 || ranges[0][0] != base + 0x700 || ranges[0][1] != base + 0x1000) return 4;

    donated = 0;
    other_headers[0].p_vaddr = 0x900;
    __crabc_mallocng_donate_gaps(auxv);
    if (donated != 3 || ranges[0][0] != base || ranges[0][1] != base + 0x180) return 5;

    donated = 0;
    other_headers[0].p_vaddr = UINTPTR_MAX;
    __crabc_mallocng_donate_gaps(auxv);
    if (donated != 0) return 6;

    donated = 0;
    interpreter_headers[1] = (Elf64_Phdr){ .p_type = PT_GNU_RELRO, .p_vaddr = 0x100, .p_memsz = 0x100 };
    other_headers[0] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R, .p_vaddr = 0x800, .p_memsz = 1 };
    __crabc_mallocng_donate_gaps(auxv);
    if (donated != 0) return 2;

    donated = 0;
    other_headers[0].p_memsz = 0;
    main_headers[0].p_vaddr = UINTPTR_MAX;
    main_headers[0].p_memsz = 2;
    __crabc_mallocng_donate_gaps(auxv);
    if (donated != 0) return 3;
    return 0;
}
