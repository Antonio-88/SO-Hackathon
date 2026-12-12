import json
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

buckets = ["<10us", "<100us", "<1ms", "<10ms", ">=10ms"]
folder = "results"

for filename in os.listdir(folder):
    if not filename.endswith(".json"):
        continue

    filepath = os.path.join(folder, filename)
    samples = []

    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()
            if line != "":
                data = json.loads(line)
                samples.append(data)

    if len(samples) == 0:
        continue

    timp = []
    syscalls = []
    t0 = samples[0]["timestamp"]

    for s in samples:
        timp.append(s["timestamp"] - t0)
        syscalls.append(s["syscall_count"])

    plt.figure()
    plt.plot(timp, syscalls, marker="o")
    plt.title(filename)
    plt.xlabel("Timp (s)")
    plt.ylabel("Syscalls")
    plt.savefig(filepath.replace(".json", "_timp.png"))
    plt.close()
    hist = [0, 0, 0, 0, 0]

    for s in samples:
        h = s["syscall_duration_histogram"]
        for i in range(5):
            hist[i] = hist[i] + h[i]

    plt.figure()
    plt.bar(buckets, hist)
    plt.title(filename)
    plt.xlabel("Duration")
    plt.ylabel("Number of Syscalls")
    plt.savefig(filepath.replace(".json", "_hist.png"))
    plt.close()
