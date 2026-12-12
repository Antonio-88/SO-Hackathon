#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/libbpf.h>
#include <getopt.h>
#include <time.h>

#include "observer.h"
#include "observer.skel.h"

#define SAMPLE_INTERVAL_SEC 1

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

static int parse_pid(const char *str, pid_t *pid)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(str, &end, 10);
	if (errno || end == str || *end || val <= 0 || val > INT_MAX)
		return -1;

	*pid = (pid_t)val;
	return 0;
}

static void stats_add(struct syscall_stats *dst,
			  const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] += src->duration_hist[b];

	dst->errors += src->errors;
	dst->unmatched_exits += src->unmatched_exits;
	dst->start_failures += src->start_failures;
}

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

static void print_sample(FILE *f, pid_t pid, const struct syscall_stats *s)
{
	unsigned long long calls = 0;
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		calls += s->duration_hist[b];

	fprintf(f, "{\"timestamp\":%lld,\"pid\":%d", (long long)time(NULL), pid);
	fprintf(f, ",\"syscall_count\":%llu", calls);
	fprintf(f, ",\"syscall_errors\":%llu", (unsigned long long)s->errors);
	fprintf(f, ",\"unmatched_exits\":%llu",
		(unsigned long long)s->unmatched_exits);
	fprintf(f, ",\"start_failures\":%llu",
		(unsigned long long)s->start_failures);
	fprintf(f, ",\"syscall_duration_histogram\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		fprintf(f, "%s%llu", b ? "," : "",
			(unsigned long long)s->duration_hist[b]);
	fprintf(f, "]}\n");
	fflush(f);
}

int main(int argc, char **argv)
{
	struct syscall_stats prev = {0}, cur, delta;
	struct syscall_stats *percpu = NULL;
	struct observer_bpf *skel = NULL;
	double interval = SAMPLE_INTERVAL_SEC;
	int duration = 0;
	const char *out_path = NULL;
	FILE *out = stdout;
	int ret = 1;
	int ncpus;
	pid_t pid;
	int err, opt;

	while ((opt = getopt(argc, argv, "i:o:d:")) != -1) {
		if (opt == 'i') {
			interval = atof(optarg);
		} else if (opt == 'o') {
			out_path = optarg;
		} else if (opt == 'd') {
			duration = atoi(optarg);
		} else {
			fprintf(stderr, "Usage: %s [-i interval] [-o file] [-d duration] PID\n", argv[0]);
			return 1;
		}
	}

	if (interval <= 0 || optind + 1 != argc || parse_pid(argv[optind], &pid)) {
		fprintf(stderr, "Usage: %s [-i interval] [-o file] [-d duration] PID\n", argv[0]);
		return 1;
	}

	if (out_path) {
		out = fopen(out_path, "w");
		if (!out) {
			perror("fopen");
			return 1;
		}
	}

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "Cannot determine CPU count: %s\n",
			strerror(-ncpus));
		goto out;
	}

	percpu = calloc(ncpus, sizeof(*percpu));
	if (!percpu) {
		perror("calloc");
		goto out;
	}

	skel = observer_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF object\n");
		goto out;
	}
	skel->rodata->target_tgid = pid;

	err = observer_bpf__load(skel);
	if (!err)
		err = observer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to load/attach BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	struct timespec ts = {
		.tv_sec = (time_t)interval,
		.tv_nsec = (long)((interval - (time_t)interval) * 1e9),
	};
	time_t start_time = time(NULL);

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", pid);

	while (!stopping) {
		nanosleep(&ts, NULL);
		if (stopping)
			break; /* don't emit a partial interval */

		err = read_totals(skel->maps.stats, percpu, ncpus, &cur);
		if (err) {
			fprintf(stderr, "Failed to read stats: %s\n",
				strerror(-err));
			goto out;
		}
		delta = cur;
		stats_sub(&delta, &prev);
		prev = cur;
		print_sample(out, pid, &delta);

		if (duration > 0 && time(NULL) - start_time >= duration)
			break;
	}
	ret = 0;

out:
	observer_bpf__destroy(skel);
	free(percpu);
	if (out && out != stdout)
		fclose(out);
	return ret;
}