#include <arpa/nameser.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static const unsigned char packet[] = {
    0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
    3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
    0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4,
    192, 0, 2, 1
};

int main(void)
{
    unsigned char copy[sizeof packet];
    const unsigned char *end = packet + sizeof packet;
    const unsigned char *question = packet + 12;
    const unsigned char *answer = packet + 12 + 21;
    const unsigned char wire[] = {0x12, 0x34, 0x89, 0xab, 0xcd, 0xef};

    if (ns_get16(wire) != 0x1234 || ns_get32(wire + 2) != 0x89abcdefUL)
        return 1;
    if (ns_get16(packet) != 0x1234 || ns_get16(packet + 2) != 0x8180 ||
        ns_get16(packet + 4) != 1 || ns_get16(packet + 6) != 1)
        return 2;
    if (ns_get16(answer + 8 + 2) != 4 || ns_get32(answer + 2 + 4) != 300)
        return 3;

    if (ns_skiprr(question, end, ns_s_qd, 1) != 21 ||
        ns_skiprr(answer, end, ns_s_an, 1) != 16)
        return 4;
    if (ns_skiprr(question, end, ns_s_qd, 0) != 0)
        return 5;

    /* An answer cut short of its fixed fields is rejected. */
    errno = 0;
    if (ns_skiprr(answer, end - 8, ns_s_an, 1) != -1 || errno != EMSGSIZE)
        return 6;

    /* A declared RDLENGTH larger than the packet is rejected. */
    memcpy(copy, packet, sizeof packet);
    copy[12 + 21 + 10] = 0;
    copy[12 + 21 + 11] = 5;
    errno = 0;
    if (ns_skiprr(copy + 12 + 21, copy + sizeof copy, ns_s_an, 1) != -1 ||
        errno != EMSGSIZE)
        return 7;

    puts("c-abi dns packet helpers ok");
    return 0;
}
