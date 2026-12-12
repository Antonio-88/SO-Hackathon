# eBPF-Observer

## TODO_1 — `duration_bucket`

In functia `duration_bucket` verificam cat a durat un syscall. Deoarece avem ca parametru `ns` care primeste timpul pe care vrem sa il "cronometram", facem mai multe ramuri cu `if` pentru a verifica daca mapam `ns` la sub 10 microsecunde, 100 microsecunde, 1 milisecunda, 10 milisecunde, sau daca e mai mare sau egal cu 10 milisecunde. In functie de intervalul din care face parte, dam o valoare de return pe care vectorul `duration_hist[]` (care in json apare ca `syscall_duration_histogram`) o foloseste ca index ca sa salveze in ce tip de valoare se incadreaza ca timp.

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

In functia `on_sys_enter` trebuie sa salvam timpul (timestamp) unui thread in `syscall_start`. Pentru a gasi pidul threadului folosim functia `bpf_get_current_pid_tgid()` si dupa verificam daca tgid este cel corect. Daca da, ii luam timestamp cu functia `bpf_ktime_get_ns()` si o salvez in `syscall_start` cu `bpf_map_update_elem()`. Daca aceasta operatie esueaza, updatez numarul de failuri din statisticile `stats`.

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

In functia `on_sys_exit` trebuie sa actualizam statisticile salvate pe cpu ul activ pentru thread ul cautat. Pentru a gasi pid ul thread ului curent folosim functia `bpf_get_current_pid_tgid()` care returneaza identificatorul pe 64 de biti (TGID si TID). Apoi verificam daca acest pid este cel cautat folosind functia `is_target()`, iar apoi luam intr un struct de tip `syscall_stats` ce avem salvat pe cpu ul curent. Daca nu sunt erori, cautam in map-ul `syscall_start` timestamp-ul de start salvat la intrarea in syscall pentru thread ul curent, iar daca acesta nu exista inseamna ca incrementam `unmatched_exits` din structura. Apoi luam rezultatul lui `bpf_ktime_get_ns()` (timestamp-ul curent la iesire) iar daca acesta este mai mare sau egal cu timpul de start, salvam durata rezultata, altfel `0`. Acum ca avem cat a durat syscall-ul, stergem intrarea din `syscall_start`, apelam functia de la `TODO_1` pentru a verifica in ce categorie de timp se afla durata si incrementam in `duration_hist[bucket]`, iar daca `ctx->ret < 0` incrementam si `errors`.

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

In functia `on_thread_exit` trebuie sa stergem pidul threadului care s-a incheiat din `syscall_start`. In primul rand verificam ca are tgid corect la fel ca inainte si apoi stergem threadul folosind `bpf_map_delete_elem()`.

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

In `main.c` in functia `stats_sub` trebuie sa scadem din statisticile din destinatie (`dst`) pe cele din sursa (`src`). Am facut in acelasi mod ca in functia implementata deja `stats_add`, doar ca in loc de `+` am pus `-`. Asa fac diferenta din fiecare field din `syscall_stats`.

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

In functia `read_totals` citim statisticile adunate pe fiecare core din map-ul `stats`. Mai intai citim cu `bpf_map__lookup_elem()` la cheia `0` intrarile de pe fiecare cpu in vectorul `percpu` si verificam daca nu au aparut erori. Daca totul e ok, resetam la `0` structura `total` cu `memset()` pentru a scrie noile date, iar apoi parcurgem toate core-urile si adunam in `total` statisticile fiecarui cpu folosind `stats_add()`. La final returnam `0` pentru a indica ca citirea a reusit.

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