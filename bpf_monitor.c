// Minimal eBPF per-function latency monitor (BCC).
//
// Measures server-side processing delay for each watched TCP port:
//   latency = t_first_send - t_last_recv

// Compat shim for BCC 0.36 on Linux 7.x headers
#define BPF_TRACE_FENTRY_MULTI   0x7f01
#define BPF_TRACE_FEXIT_MULTI    0x7f02
#define BPF_TRACE_FSESSION       0x7f03
#define BPF_TRACE_FSESSION_MULTI 0x7f04
#define BPF_F_CPU                (1ULL << 40)
#define BPF_F_ALL_CPUS           (1ULL << 41)

// BCC's bundled uapi bpf.h predates struct bpf_task_work, but kernel
// include/linux/bpf.h takes its sizeof/alignof. Mirror the uapi definition.
struct bpf_task_work {
    unsigned long long __opaque;
} __attribute__((aligned(8)));

#include <uapi/linux/ptrace.h>
#include <uapi/linux/in.h>
#include <net/sock.h>

#define TCP_CLOSE_STATE 7

struct event {
    u64 latency_ns;
    u16 port;
};

BPF_HASH(watched_ports, u16, u8, 256);   // function ports to monitor
BPF_HASH(recv_inflight, u64, u64, 8192); // tid -> (u64)sock during tcp_recvmsg
BPF_HASH(flow_ts, u64, u64, 65536);      // (u64)sock -> last recv timestamp (ns)
BPF_RINGBUF_OUTPUT(events, 64);          // stream latency samples to user space

static __always_inline u16 get_lport(struct sock *sk)
{
    u16 lport = 0;
    bpf_probe_read_kernel(&lport, sizeof(lport), &sk->__sk_common.skc_num);
    return lport;
}

// 1. Entry of tcp_recvmsg: remember the socket if its local port is watched.
int kprobe__tcp_recvmsg(struct pt_regs *ctx, struct sock *sk)
{
    u16 lport = get_lport(sk);
    if (!watched_ports.lookup(&lport))
        return 0;

    u64 tid = bpf_get_current_pid_tgid();
    u64 sk_key = (u64)sk;
    recv_inflight.update(&tid, &sk_key);
    return 0;
}

// 2. Return of tcp_recvmsg: when bytes arrived (ret > 0), stamp last_recv_ts.
int kretprobe__tcp_recvmsg(struct pt_regs *ctx)
{
    u64 tid = bpf_get_current_pid_tgid();
    u64 *sk_ptr = recv_inflight.lookup(&tid);
    if (!sk_ptr)
        return 0;

    u64 sk_key = *sk_ptr;
    recv_inflight.delete(&tid);

    if ((int)PT_REGS_RC(ctx) <= 0)
        return 0;

    u64 now = bpf_ktime_get_ns();
    flow_ts.update(&sk_key, &now);
    return 0;
}

// 3. First tcp_sendmsg after a recv: compute latency and emit an event.
int kprobe__tcp_sendmsg(struct pt_regs *ctx, struct sock *sk)
{
    u64 sk_key = (u64)sk;
    u64 *ts = flow_ts.lookup(&sk_key);
    if (!ts)
        return 0;

    u64 lat = bpf_ktime_get_ns() - *ts;
    flow_ts.delete(&sk_key); // only count the FIRST send after recv

    struct event *e = events.ringbuf_reserve(sizeof(*e));
    if (e) {
        e->latency_ns = lat;
        e->port = get_lport(sk);
        events.ringbuf_submit(e, 0);
    }
    return 0;
}

// 4. Clean up if a socket closes before replying.
TRACEPOINT_PROBE(sock, inet_sock_set_state)
{
    if (args->protocol != IPPROTO_TCP || args->newstate != TCP_CLOSE_STATE)
        return 0;

    u64 sk_key = (u64)args->skaddr;
    flow_ts.delete(&sk_key);
    return 0;
}
