# eBPF-Observer

## TODO_1 — `duration_bucket`

In the `duration_bucket` function, we check how long a syscall lasted. Since we have `ns` as a parameter, which receives the time we want to "measure", we use several `if` branches to check whether we map `ns` to under 10 microseconds, 100 microseconds, 1 millisecond, 10 milliseconds, or if it is greater than or equal to 10 milliseconds. Depending on the interval it falls into, we return a value that the `duration_hist[]` array (which appears in JSON as `syscall_duration_histogram`) uses as an index to save which time category it fits into.

```c
static __always_inline __u32 duration_bucket(__u64 ns)
{
	/* TODO 1: Map ns to a bucket: <10us, <100us, <1ms, <10ms, >=10ms. */
	if (ns < 10000ULL) {
		return 0;
	} else if (ns < 100000ULL) {
		return 1;
	} else if (ns < 1000000ULL) {
		return 2;
	} else if (ns < 10000000ULL) {
		return 3;
	}

	return 4;
}
```

---

## TODO_2 — `on_sys_enter`

In the `on_sys_enter` function, we need to save a thread's timestamp in `syscall_start`. To find the thread's PID, we use the `bpf_get_current_pid_tgid()` function and then check if the TGID is the right one. If so, we get its timestamp with the `bpf_ktime_get_ns()` function and save it in `syscall_start` using `bpf_map_update_elem()`. If this operation fails, we update the number of failures in the `stats` statistics.

```c
int on_sys_enter(void *ctx)
{
	/*
	 * TODO 2: If the current thread belongs to target_tgid, store the
	 * entry timestamp (bpf_ktime_get_ns()) in syscall_start, keyed by
	 * pid_tgid. Increment start_failures if the update fails.
	 */
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	if (!is_target(pid_tgid))
		return 0;

	__u64 entry_timestamp = bpf_ktime_get_ns();

	int ret = bpf_map_update_elem(&syscall_start, &pid_tgid, &entry_timestamp, BPF_ANY);
	if (ret < 0) {
		struct syscall_stats *stats = this_cpu_stats();
		if (stats)
			stats->start_failures++;
	}
	return 0;
}
```

---

## TODO_3 — `on_sys_exit`

In the `on_sys_exit` function, we need to update the statistics saved on the active CPU for the target thread. To find the current thread's PID, we use the `bpf_get_current_pid_tgid()` function, which returns the 64-bit identifier (TGID and TID). Then we check if this PID is the one we are looking for using the `is_target()` function, and then we retrieve into a `syscall_stats` struct what we have saved on the current CPU. If there are no errors, we look up in the `syscall_start` map the start timestamp saved upon syscall entry for the current thread, and if it does not exist, it means we increment `unmatched_exits` in the struct. Then we get the result of `bpf_ktime_get_ns()` (the current timestamp on exit), and if it is greater than or equal to the start time, we save the resulting duration, otherwise `0`. Now that we know how long the syscall took, we delete the entry from `syscall_start`, call the function from `TODO_1` to check which time category the duration falls into and increment `duration_hist[bucket]`, and if `ctx->ret < 0`, we also increment `errors`.

```c
int on_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
	/*
	 * TODO 3: For target threads:
	 *  - look up the entry timestamp; if missing, increment unmatched_exits
	 *  - compute the duration, delete the entry from syscall_start
	 *  - increment the matching duration_hist bucket
	 *  - increment errors if ctx->ret < 0
	 */
	__u64 tgid = bpf_get_current_pid_tgid();
	__u64 full_tgid = tgid;

	if (!is_target(tgid))
		return 0;

	struct syscall_stats *st = this_cpu_stats();

	if (!st)
		return 0;

	__u64 *start = bpf_map_lookup_elem(&syscall_start, &full_tgid);

	if (!start) {
		st->unmatched_exits++;
		return 0;
	}

	__u64 current = bpf_ktime_get_ns();
	__u64 duration;

	if (current >= *start) {
		duration = current - *start;
	} else {
		duration = 0;
	}

	bpf_map_delete_elem(&syscall_start, &full_tgid);
	__u32 bucket = duration_bucket(duration);

	if (bucket < 5)
		st->duration_hist[bucket]++;

	if (ctx->ret < 0)
		st->errors++;

	return 0;
}
```

---

## TODO_4 — `on_thread_exit`

In the `on_thread_exit` function, we need to delete the PID of the thread that finished from `syscall_start`. First, we check that it has the right TGID just like before, and then we delete the thread using `bpf_map_delete_elem()`.

```c
int on_thread_exit(void *ctx)
{
	/* TODO 4: Remove the exiting target thread's entry from syscall_start. */
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	if (!is_target(pid_tgid))
		return 0;

	bpf_map_delete_elem(&syscall_start, &pid_tgid);
	return 0;
}
```

---

## TODO_5 — `stats_sub`

In `main.c`, in the `stats_sub` function, we need to subtract the statistics in the source (`src`) from those in the destination (`dst`). We did it the same way as in the already implemented `stats_add` function, except instead of `+` we put `-`. This way, we calculate the difference for each field in `syscall_stats`.

```c
static void stats_sub(struct syscall_stats *dst,
		      const struct syscall_stats *src)
{
	/* TODO 5: dst -= src, field by field (see stats_add()). */
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] -= src->duration_hist[b];

	dst->errors -= src->errors;
	dst->unmatched_exits -= src->unmatched_exits;
	dst->start_failures -= src->start_failures;
}
```

---

## TODO_6 — `read_totals`

In the `read_totals` function, we read the statistics gathered on each core from the `stats` map. First, we read with `bpf_map__lookup_elem()` at key `0` the entries from each CPU into the `percpu` array and check if any errors occurred. If everything is okay, we reset the `total` struct to `0` with `memset()` in order to write the new data, and then we iterate through all the cores and add each CPU's statistics into `total` using `stats_add()`. Finally, we return `0` to indicate that the read succeeded.

```c
static int read_totals(const struct bpf_map *map, struct syscall_stats *percpu,
		       int ncpus, struct syscall_stats *total)
{
	__u32 zero = 0;
	int cpu;
	int err;

	/*
	 * TODO 6: stats is a PERCPU_ARRAY. Read key 0 into percpu (one entry
	 * per CPU) with bpf_map__lookup_elem() and sum all entries into total.
	 */
	err = bpf_map__lookup_elem(map, &zero, sizeof(zero), percpu, sizeof(*percpu) * ncpus, 0);

	if (err)
		return err;

	memset(total, 0, sizeof(*total));
	for (cpu = 0; cpu < ncpus; cpu++) {
		stats_add(total, &percpu[cpu]);
	}

	return 0;
}
```

# Bonus 1 — Command-Line Options (`-i`, `-o`, `-d`)

The userspace observer (`observer/main.c`) was extended using `getopt()` to support configurable sampling intervals, output redirection, and bounded execution durations while preserving the default behavior when no flags are provided:

* **`-i <interval>`** — Sets the sampling interval in seconds (supports sub-second values such as `0.1` or `0.5`). Replaced `sleep()` with `nanosleep()` to support nanosecond-level precision.
* **`-o <file>`** — Redirects the JSON output stream directly to the specified file path instead of `stdout`.
* **`-d <duration>`** — Automatically stops data collection after the specified number of seconds, tracking elapsed time with `clock_gettime(CLOCK_MONOTONIC, ...)`.

### Usage Example
```bash
sudo ./bazel-bin/observer/observer -i 0.5 -d 5 -o results/test.json <PID>
```
# Bonus 2 — Results Visualization (`plot_results.py`)

To visually analyze the collected JSON telemetry, `plot_results.py` was implemented using `matplotlib`. The script iterates over all `.json` files in `results/` and generates two plots per benchmark run:
1. **`*_timp.png`** — Time-series plot showing the evolution of `syscall_count` over the execution lifetime.
2. **`*_hist.png`** — Bar chart displaying the syscall duration distribution across the 5 latency buckets (`<10us`, `<100us`, `<1ms`, `<10ms`, `>=10ms`).

### Generating the Plots
```bash
python3 plot_results.py
```

### Results and Observations

#### 1. `cpu-intensive` Workload (SHM vs. UNIX Socket vs. Network Socket)
* **Shared Memory (`shm`):** The syscall count stays near `0` throughout almost the entire execution because data is exchanged directly in user-space shared memory without kernel transitions.
* **UNIX Domain Socket (`unix`) and Network Socket (`net`):** Both exhibit a significantly higher volume of syscalls (`read`/`write`) required to copy messages through the kernel.

| IPC Mechanism | Time-Series (`syscall_count`) | Latency Histogram |
| :--- | :---: | :---: |
| **SHM** | ![CPU SHM Time](results/cpu-intensive-shm-consumer_timp.png) | ![CPU SHM Hist](results/cpu-intensive-shm-consumer_hist.png) |
| **UNIX Socket** | ![CPU UNIX Time](results/cpu-intensive-unix-consumer_timp.png) | ![CPU UNIX Hist](results/cpu-intensive-unix-consumer_hist.png) |
| **Network Socket** | ![CPU Net Time](results/cpu-intensive-net-consumer_timp.png) | ![CPU Net Hist](results/cpu-intensive-net-consumer_hist.png) |

#### 2. `io-intensive` Workload (SHM vs. UNIX Socket vs. Network Socket)
* Unlike `cpu-intensive` (where most syscalls complete in `<10us`), the `io-intensive` latency histogram shifts noticeably toward the `<1ms` and `<10ms` buckets, reflecting blocking I/O operations and synchronization overhead.

| IPC Mechanism | Time-Series (`syscall_count`) | Latency Histogram |
| :--- | :---: | :---: |
| **SHM** | ![IO SHM Time](results/io-intensive-shm-consumer_timp.png) | ![IO SHM Hist](results/io-intensive-shm-consumer_hist.png) |
| **UNIX Socket** | ![IO UNIX Time](results/io-intensive-unix-consumer_timp.png) | ![IO UNIX Hist](results/io-intensive-unix-consumer_hist.png) |
| **Network Socket** | ![IO Net Time](results/io-intensive-net-consumer_timp.png) | ![IO Net Hist](results/io-intensive-net-consumer_hist.png) |
