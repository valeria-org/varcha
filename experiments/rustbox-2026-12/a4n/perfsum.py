import sys, collections, statistics
d = collections.defaultdict(list)
order = []
for line in open(sys.argv[1]):
    p = line.strip().split(',')
    if len(p) != 4: continue
    job, b, rep, n = p
    d[(job, b)].append(int(n))
    if b not in order: order.append(b)
jobs = []
for (job, b) in d:
    if job not in jobs: jobs.append(job)
print("job," + ",".join(f"{b} median,{b} spread" for b in order) + "," + ",".join(f"{b}-{order[0]}" for b in order[1:]))
for job in jobs:
    meds = [statistics.median(d[(job, b)]) for b in order]
    spreads = [max(d[(job, b)]) - min(d[(job, b)]) for b in order]
    print(job + "," + ",".join(f"{m:.0f},{s}" for m, s in zip(meds, spreads)) + "," + ",".join(f"{m - meds[0]:+.0f}" for m in meds[1:]))
