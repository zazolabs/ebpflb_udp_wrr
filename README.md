# About

eBPF based UDP load balancer implementing weighted round robin algorithm - spreading load to local listeners, weights can change dynamically. So a clever deamon can update its weight depending on the load.

# Build

Basic requirements: clang, bpftool,gcc - install as required on your build system

```
make
```

# Run

Run with userspace:
```
sudo bin/ebpflb_udp_wrr lo
```

Help:
````
Usage: bin/ebpflb_udp_wrr [-t ] [-e seconds] <ifname>
-t trace all
-e <sec> enable gateways expiration
-u use gateway registration in userspace

```
-t enable tracking - monitor via sudo cat  /sys/kernel/debug/tracing/trace_pipe
-e <sec> enables registration expiration , if registration is not updated in <sec> time, it is removed
-u by default do all in kernel, -u enables registration processing in userspace to be used for development
...


Alternatively use xdp-loader to attach the programm to interface:

```
sudo xdp-loader load -m skb lo build/ebpflb_udp_wrr.bpf.o
```

To unload:
```
sudo xdp-loader unload -a lo
```


If you use xdp-loader need to update parameters inside src/ebpflb_udp_wrr.bpf.c
and recompile:
const volatile __u64 expire_gws_ns = 0; <- time to expire a gateway in nano seconds
const volatile bool trace_all = false; <- enable tracing
const volatile bool pgw_regs = true; <- can disable registration processing.

You can use ip utility to manage the program too.


# Synchronization

Got hit by a clang compiler bug while trying to use atomic var update, so use i've used spin_locks instead.

fatal error: error in backend: Cannot select: 0x5c88e7663c70: i64,ch = AtomicLoadSub<(load store seq_cst (s32) on %ir.6)> 0x5c88e76bb7b0:1, FrameIndex:i64<4>, 0x5c88e76bb7b0, ebpflb_udp_wrr.bpf.c:137:9 @[ ebpflb_udp_wrr.bpf.c:404:23 ]
  0x5c88e7663ea0: i64 = FrameIndex<4>
  0x5c88e76bb7b0: i64,ch = load<(load (s32) from %ir.247, !tbaa !577), anyext from i32> 0x5c88e7664760, 0x5c88e76bb9e0, undef:i64, ebpflb_udp_wrr.bpf.c:137:39 @[ ebpflb_udp_wrr.bpf.c:404:23 ]
    0x5c88e76bb9e0: i64 = add nuw 0x5c88e76bb190, Constant:i64<8>, ebpflb_udp_wrr.bpf.c:137:39 @[ ebpflb_udp_wrr.bpf.c:404:23 ]
      0x5c88e76bb190: i64,ch = CopyFromReg 0x5c88e75c25f0, Register:i64 %13, ebpflb_udp_wrr.bpf.c:137:39 @[ ebpflb_udp_wrr.bpf.c:404:23 ]
        0x5c88e76609a0: i64 = Register %13
      0x5c88e76608c0: i64 = Constant<8>
    0x5c88e76bb970: i64 = undef
In function: ebpflb_udp_wrr_load_balancer
PLEASE submit a bug report to https://github.com/llvm/llvm-project/issues/ and include the crash backtrace, preprocessed source, and associated run script.
Stack dump:
0.  Program arguments: clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I../build -I../third_party/libbpf/include/uapi -I./ -idirafter /usr/lib/llvm-18/lib/clang/18/include -idirafter /usr/local/include -idirafter /usr/include/x86_64-linux-gnu -idirafter /usr/include -c ebpflb_udp_wrr.bpf.c -o ../build/ebpflb_udp_wrr.tmp.bpf.o
1.  <eof> parser at end of file
2.  Code generation
3.  Running pass 'Function Pass Manager' on module 'ebpflb_udp_wrr.bpf.c'.
4.  Running pass 'BPF DAG->DAG Pattern Instruction Selection' on function '@ebpflb_udp_wrr_load_balancer'


# Performance:

To be evaluated.
