#define _GNU_SOURCE 1

#include <fmtmsg.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(condition, message) \
    do { \
        if (!(condition)) { \
            puts(message); \
            return 1; \
        } \
    } while (0)

int main(void)
{
    CHECK(fmtmsg(0, "ignored", MM_ERROR, "ignored", NULL, NULL) == MM_OK,
          "fmtmsg no route");
    CHECK(setenv("MSGVERB", "label:severity:text:action:tag", 1) == 0,
          "MSGVERB setup");
    CHECK(fmtmsg(MM_PRINT, "LBL", MM_ERROR, "TEXT", "FIX", "TAG") == MM_OK,
          "fmtmsg print");
    CHECK(setenv("MSGVERB", "label:text", 1) == 0, "MSGVERB selection setup");
    CHECK(fmtmsg(MM_PRINT, "LBL", MM_INFO, "TEXT", "FIX", "TAG") == MM_OK,
          "fmtmsg MSGVERB selection");

    puts("c-abi legacy formatting ok");
    return 0;
}
