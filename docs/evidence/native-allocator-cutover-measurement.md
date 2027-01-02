# Native allocator cutover: paired measurement

On 2027-01-01, before removing the C mimalloc runtime route, the pinned C
mimalloc v3.5.0 static product and the native bitmap static product were built
from the same checkout and flags with only the allocator backend differing.
One C probe compiled by each product with identical flags ran fresh processes
over allocation-heavy, threaded and fork workloads, alternating order across
11 pairs after one warm-up process per binary. Both probes were static
`ET_EXEC`; the bitmap probe named `crabc_allocator` and no mimalloc symbols,
while the C probe named mimalloc.

Host: Linux 7.3.9-0-stable x86_64, 32 CPUs. Load average before
`1.79 3.97 6.66`; after `2.57 3.94 6.55`.

| Workload | Backend | Runs | Wall median (ns) | CPU median (ns) | Max RSS median (KiB) |
| --- | --- | ---: | ---: | ---: | ---: |
| alloc | accepted-c | 11 | 24,721,048 | 24,631,000 | 30,436 |
| alloc | bitmap | 11 | 17,665,567 | 17,617,000 | 14,080 |
| threaded | accepted-c | 11 | 29,913,221 | 205,238,000 | 138,752 |
| threaded | bitmap | 11 | 21,019,672 | 146,079,000 | 67,072 |
| fork | accepted-c | 11 | 43,007,076 | 175,381,000 | 34,304 |
| fork | bitmap | 11 | 23,275,876 | 90,838,000 | 26,624 |

Bitmap/accepted-c median ratios were 0.715 wall, 0.715 CPU and 0.463 max RSS
for allocation-heavy; 0.703 wall, 0.712 CPU and 0.483 max RSS for threaded;
and 0.541 wall, 0.518 CPU and 0.776 max RSS for fork. Every measured median
and every range in the retained run favored the native bitmap allocator, so
the cutover proceeded.
