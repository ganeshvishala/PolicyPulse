import json, sys
for l in open(sys.argv[1]):
    try:
        d = json.loads(l)
    except Exception:
        continue
    print("== %(rules_per_fw)s rules x %(firewalls)s fw  total=%(total)s  peak_rss=%(peak_rss_mb)s MB  xlsx=%(xlsx_mb)s MB  mem=%(tracemalloc)s" % d)
    for s in d["stages"]:
        print("   %-34s wall %7.2f  cpu %7.2f  peak_traced %s  retained %s" % (s["stage"], s["wall_s"], s["cpu_s"], s["peak_traced_mb"], s["retained_mb"]))
