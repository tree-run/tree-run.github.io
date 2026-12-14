+++
date = '2026-11-28T21:02:30+08:00'
draft = false
title = '堆'
tags = ["heap","ptmalloc2","chunk"]
categories = ["CTF"]
summary = "本文围绕 glibc 的 ptmalloc2 分配器，梳理堆管理的核心概念：chunk 结构、size 标志位、arena 与 top chunk、tcache/fastbin/smallbin/largebin/unsorted bin、malloc/free 分配释放流程、chunk 分割与合并、mmap 阈值等下属机制"
+++

## 堆概述

### 什么是堆 

在程序运行过程中，堆可以提供动态分配的内存，允许程序申请大小未知的内存。堆其实就是程序虚拟地址空间的一块连续的线性区域，它由低地址向高地址方向增长。我们一般称管理堆的那部分程序为堆管理器。

堆管理器处于用户程序与内核中间，主要做以下工作

1. `响应用户的申请内存请求，向操作系统申请内存，然后将其返回给用户程序`。同时，为了保持内存管理的高效性，内核一般都会预先分配很大的一块连续的内存，然后让堆管理器通过某种算法管理这块内存。只有当出现了堆空间不足的情况，堆管理器才会再次与操作系统进行交互。
2. `管理用户所释放的内存`。一般来说，用户释放的内存并不是直接返还给操作系统的，而是由堆管理器进行管理。这些释放的内存可以来响应用户新申请的内存的请求。

Linux 中早期的堆分配与回收由 Doug Lea 实现，但它在并行处理多个线程时，会共享进程的堆内存空间。因此，为了安全性，一个线程使用堆时，会进行加锁。
然而，与此同时，加锁会导致其它线程无法使用堆，降低了内存分配和回收的高效性。同时，如果在多线程使用时，没能正确控制，也可能影响内存分配和回收的正确性。Wolfram Gloger 在 Doug Lea 的基础上进行改进使其可以支持多线程，这个堆分配器就是 ptmalloc 。在 glibc-2.3.x. 之后，glibc 中集成了 `ptmalloc2`

目前 Linux 标准发行版中使用的堆分配器是 glibc 中的堆分配器：ptmalloc2。ptmalloc2 主要是通过 `malloc/free` 函数来分配和释放内存块。

需要注意的是，在内存分配与使用的过程中，Linux 有这样的一个基本内存管理思想，**只有当`真正`访问一个地址的时候，系统才会建立虚拟页面与物理页面的映射关系**。 所以虽然操作系统已经给程序分配了很大的一块内存，但是这块内存其实只是虚拟内存。只有当用户使用到相应的内存时，系统才会真正分配物理页面给用户使用

### 堆的基本操作

#### malloc(size_t n)

 1. 返回一块新分配的chunk的指针，这块chunk**至少提供n字节可用空间**；
malloc 给你的可用空间 ≥ 你申请的 n，不是严格等于 n，glibc 会向上对齐到对应的 bin 大小。

> 比如你 malloc (10)，64 位下最小 chunk 是 0x20（32 字节），你拿到的可用空间实际是 24 字节。

2. 如果内存不足，返回NULL。
另外，在ANSI C标准系统上，分配失败时会把errno置为ENOMEM（内存不足）。

3. 如果 n = 0，malloc 依然会返回一个**最小尺寸的chunk**。

    64bit 最小 chunk：
    - 旧版 glibc：`0x18`（24 字节）
    - 新版（tcache）：`0x20`（32 字节），包含 `prev_size + size + 两个fd/bk指针`
glibc 里 malloc (0) 会分配一个最小 chunk，依然能 free，这是堆题一个常见考点

4. 在大多数系统里，size_t 是无符号类型。
所以如果你传入负数作为参数，负数会被解释成一个非常巨大的内存申请大小，
这种申请通常会分配失败。

```c
int x = -1;
malloc(x);
```

比如，x 会被转成超大无符号数（0xffffffff...），直接申请巨大内存，大概率失败返回 NULL。 很多 off-by-one、整数溢出题目就是利用这个特性

#### free(void* p)

1. **`free(NULL)` 是安全的，不会崩溃** 

   很多题目里会利用这个特性，不需要额外判空；但 **重复 free（double free）是高危漏洞**

> double free：同一个指针连续两次 free，是经典堆漏洞

2. **只有 malloc/realloc 这类分配出来的指针才能 free** 
  
   随便传一个栈地址、全局地址、随机地址进去 free，直接触发崩溃（invalid free）。

3. **大块 free 会归还内存给系统（mmap 块）** 
  
   小 chunk 是留在 glibc 的 bin/tcache 里缓存，不会还给内核； 很大的 chunk（mmap 分配）free 的时候会调用`munmap`直接还给操作系统

> 这个点经常用来区分：`tcache /fastbin/smallbin /mmap chunk` 的行为差异。

4. `program footprint`：程序内存占用（进程在内存中的总大小） 
  
   `mallopt`：glibc 的参数配置接口，可以关闭 “释放大块自动归还内核” 这个机制。


#### 内存分配背后的系统调用 

在前面提到的函数中，无论是 malloc 函数还是 free 函数，我们动态申请和释放内存时，都经常会使用，但是它们并不是真正与系统交互的函数。这些函数背后的系统调用主要是 `(s)brk 函数`以及 `mmap`, `munmap函数`

###### (s)brk

对于堆的操作，操作系统提供了 brk 函数，glibc 库提供了 sbrk 函数，我们可以通过增加 `brk`的大小来向操作系统申请内存。

初始时，堆的起始地址 `start_brk` 以及堆的当前末尾 `brk` 指向同一地址。根据是否开启 `ASLR`，两者的具体位置会有所不同

- 不开启 ASLR 保护时，start_brk 以及 brk 会指向 data/bss 段的结尾。
- 开启 ASLR 保护时，start_brk 以及 brk 也会指向同一位置，只是这个位置是在 data/bss 段结尾后的随机偏移处。

###### mmap

`malloc` 会使用 `mmap` 来创建独立的匿名映射段。匿名映射的目的主要是可以申请以 0 填充的内存，并且这块内存仅被调用进程所使用。

## 堆相关数据结构

### 微观结构——用于具体处理堆的分配与回收中的内存块

这里首先介绍堆的一些主要内部结构，**堆的漏洞利用与这些结构密切相关**

#### malloc_chunk

##### 概述

在程序的执行过程中，我们称由 `malloc` 申请的内存为 `chunk` 。这块内存在 `ptmalloc` 内部用 `malloc_chunk` 结构体来表示。当程序申请的 `chunk` 被 `free` 后，会被加入到相应的空闲管理列表中

非常有意思的是，**无论一个 `chunk` 的大小如何，处于分配状态还是释放状态，它们都使用一个统一的结构**
虽然它们使用了同一个数据结构，但是根据是否被释放，它们的表现形式会有所不同

malloc_chunk 的结构如下

```c
# ifndef INTERNAL_SIZE_T 
# define INTERNAL_SIZE_T size_t 
# endif

struct malloc_chunk {

    INTERNAL_SIZE_T      prev_size;  /* 前一个chunk的大小（仅当前面chunk空闲时有效，含头部）*/   
    INTERNAL_SIZE_T      size;       /* chunk总字节数，包含本chunk的头部开销 */
    
    struct malloc_chunk* fd;         /* 双向链表前向指针 —— 只有chunk空闲时才会使用 */
    struct malloc_chunk* bk;         /* 双向链表后向指针 —— 只有chunk空闲时才会使用 */
    
    /* 仅用于 large 块：指向更大尺寸的下一个chunk */
    struct malloc_chunk* fd_nextsize; /* double links -- used only if free. */
    struct malloc_chunk* bk_nextsize;
};
```

>一般来说， `size_t` 被定义为 `unsigned long` ，其在 64 位中是 64 位无符号整数，32 位中是 32 位无符号整数。

下面我们来看 `chunk` 结构体，各个字段的具体的解释如下：

- **prev_size**,
    - 如果该 `chunk` 的 **物理相邻的前一地址 chunk（两个指针的地址差值为前一 chunk 大小）** 是空闲的话，那该字段记录的是前一个 `chunk` 的大小 (包括 `chunk` 头)。
    - 否则，该字段8个字节可以用来存储物理相邻的前一个 chunk 的数据，glibc 不会读它，这就是 unlink、null-byte off-by-one 利用的根基** 
    - 这里的前一 `chunk` 指的是较低地址的 `chunk` **

- **size** 
    - 该 `chunk` 的大小，大小必须是 `MALLOC_ALIGNMENT` 的整数倍。如果申请的内存大小不是 `MALLOC_ALIGNMENT` 的整数倍，会被转换满足大小的最小的 `MALLOC_ALIGNMENT` 的倍数，这通过 `request2size()` 宏完成。
    - 32 位系统中， `MALLOC_ALIGNMENT` 可能是 `4` 或 `8` ；64 位系统中，`MALLOC_ALIGNMENT` 是 `8`。 
    - 该字段的低三个比特位对 `chunk` 的大小没有影响，它们从高到低分别表示
        - NON_MAIN_ARENA，记录当前 `chunk` 是否不属于主线程，1 表示不属于，0 表示属于。
        - IS_MAPPED，记录当前 `chunk` 是否是由 mmap 分配的。
        - PREV_INUSE，记录前一个 `chunk` 块是否被分配。
            - 一般来说，堆中第一个被分配的内存块的 size 字段的 P 位都会被设置为 1，以便于防止访问前面的非法内存。
            - 当一个 `chunk` 的 size 的 P 位为 0 时，我们能通过 `prev_size` 字段来获取上一个 `chunk` 的大小以及地址：
                - 当前 chunk 起始地址：`curr`
                - `curr->prev_size` = 前一块的大小 `pre_size`
                - 前一个 chunk 起始地址 = `curr` − `pre_size`
            - 这也方便进行空闲 `chunk` 之间的合并：
                - 设我们现在 free 的这块叫 `P`
                - 向前合并（左边，低地址邻居）
                    - 看 `P` 的 size 里的 PREV_INUSE (P 位)
                        - PREV_INUSE = 0 → 左边邻居是空闲，触发向前合并
                        - PREV_INUSE = 1 → 左边邻居正在使用，不能向前合并
                - 向后合并（右边，高地址邻居）
                    - 先算出右边邻居的起始地址：`next_chunk = (void*)P + P->size`
                    - 再看 `next_chunk` 的 size 的 P 位：
                        - `next_chunk->size & 1 == 0` → 右边邻居空闲，触发向后合并
                        - `next_chunk->size & 1 == 1` → 右边在用，不能向后合并
                - 但是！有例外：fastbin 不会合并！
                    - 如果释放的 chunk 大小属于 fastbin 范围：
                        - ✅ 直接丢进 fastbin 单向链表 
                        - ❌ **不做任何相邻合并检查**，不管左右邻居是不是空闲，不合并！ 
                    - 这就是 fastbin 的特点：为了速度，牺牲合并。
                - tcache 同样：进入 tcache 的 chunk **不会触发合并**。

- **fd，bk**
    - `chunk` 处于分配状态时，从 fd 字段开始是用户的数据。 `chunk` 空闲时，会被添加到对应的空闲管理链表中，其字段的含义如下
        - fd 指向下一个（非物理相邻）空闲的 `chunk` 。
        - bk 指向上一个（非物理相邻）空闲的 `chunk` 。
        - 通过 fd 和 bk 可以将空闲的 `chunk` 块加入到空闲的 `chunk` 块链表进行统一管理。

- **fd_nextsize， bk_nextsize**，也是只有 `chunk` 空闲的时候才使用，不过其用于较大的 chunk（large chunk）。
    - fd_nextsize 指向前一个与当前 `chunk` 大小不同的第一个空闲块，不包含 bin 的头指针
    - bk_nextsize 指向后一个与当前 `chunk` 大小不同的第一个空闲块，不包含 bin 的头指针
    - 一般空闲的 large `chunk` 在 `fd` 的遍历顺序中，按照`由大到小`的顺序排列。**这样做可以避免在寻找合适 chunk 时挨个遍历**

> 自 glibc 2.26 版本起，在 32 位 glibc 中，`MALLOC_ALIGNMENT` 宏的定义在编译时优先选择 `sysdeps/i386/malloc-alignment.h` 当中的定义，该值定义为一个常量：
> 
> `# define MALLOC_ALIGNMENT 16`    
> 
> 因此，对于自 2.26 版本起始的 32 位 glibc，其 `MALLOC_ALIGNMENT` 并非基于 `SIZE_SZ` 计算的 `8` ，而是和 64 位 glibc 所用值相同的 `16`。

一个已经分配的 `chunk` 的样子如下。**我们称前两个字段称为 `chunk` header，后面的部分称为 user data。每次 `malloc` 申请得到的内存指针，其实指向 `user data` 的起始处**

当一个 `chunk` 处于使用状态时，它的下一个 `chunk` 的 `prev_size` 域无效，所以下一个 `chunk` 的该部分也可以被当前 `chunk` 使用。**这就是 `chunk` 中的空间复用。**

被释放的 `chunk` 被记录在`链表`中（可能是循环双向链表，也可能是单向链表）

可以发现，如果一个 `chunk` 处于 `free` 状态，那么会有`两个位置`记录其相应的大小

1. 本身的 `size` 字段会记录，
    
2. 它后面的 `chunk` 会记录。
    
**一般情况下**，物理相邻的两个空闲 `chunk` 会被合并为一个 `chunk` 。堆管理器会通过 `prev_size` 字段以及 `size` 字段合并两个物理相邻的空闲 `chunk` 块。

#### bin

**狭义经典 bin（fastbin /smallbin/largebin）：tcache 不算 bin；广义口语里很多人会把它一并叫成 bin，但底层它是独立结构，不属于 malloc 的 bin 体系。**

|      类型      | 是否属于 bins [] | 私有 / 共享  |    链表     | 是否合并 |      排序规则      |     定位     |
| :----------: | :----------: | :------: | :-------: | :--: | :------------: | :--------: |
|    tcache    |     不属于      |   线程私有   |    单向     | 不合并  |   时间序（栈，头插）    |  最高速一级缓存   |
|   fastbin    |     不属于      | arena 共享 |    单向     | 不合并  |   时间序（栈，头插）    |  二级高速小缓存   |
| unsorted bin |      属于      | arena 共享 |   双向循环    |  —   |       无序       |   合并块中转站   |
|   smallbin   |      属于      | arena 共享 |   双向循环    | 支持合并 |      地址升序      | 固定尺寸小块长期链表 |
|   largebin   |      属于      | arena 共享 | 双向 + 尺寸索引 | 支持合并 | 同尺寸地址升序，跨尺寸按大小 |   大块长期链表   |

##### 概述

用户释放掉的 `chunk` 不会马上归还给系统，`ptmalloc` 会统一管理 `heap` 和 `mmap` 映射区域中的空闲的 `chunk`。
当用户再一次请求分配内存时，`ptmalloc` 分配器会试图在空闲的 `chunk` 中挑选一块合适的给用户。
这样可以避免频繁的系统调用，降低内存分配的开销。

在具体的实现中，`ptmalloc` 采用分箱式方法对空闲的 `chunk` 进行管理。
首先，它会根据空闲的 `chunk` 的大小以及使用状态将 `chunk` 初步分为 4 类：fast bins，small bins，large bins，unsorted bin。
每类中仍然有更细的划分，相似大小的 `chunk` 会用双向链表链接起来。也就是说，在每类 bin 的内部仍然会有多个互不相关的链表来保存不同大小的 chunk。

对于 `small bins`，`large bins`，`unsorted bin` 来说，`ptmalloc` 将它们维护在同一个数组中。这些 `bin` 对应的数据结构在 `malloc_state` 中，如下

```c
#define NBINS 128 
/* Normal bins packed as described above */ 
mchunkptr bins[ NBINS * 2 - 2 ];
```

`bins` 主要用于索引不同 `bin` 的 `fd` 和 `bk`。

为了简化在双链接列表中的使用，每个 `bin` 的 `header` 都设置为 `malloc_chunk` 类型。这样可以避免 `header` 类型及其特殊处理。但是，为了节省空间和提高局部性，只分配 `bin` 的 `fd`/`bk` 指针，然后使用 `repositioning tricks` 将这些指针视为一个`malloc_chunk*`的字段。
`bins[]` 里面每一个元素，是**双向循环链表的头结点（fake chunk）**，不是真正的用户堆块

以 32 位系统为例，bins 前 4 项的含义如下

|含义|bin1 的 fd/bin2 的 prev_size|bin1 的 bk/bin2 的 size|bin2 的 fd/bin3 的 prev_size|bin2 的 bk/bin3 的 size|
|---|---|---|---|---|
|bin 下标|0|1|2|3|

可以看到，`bin2` 的 `prev_size`、`size` 和 `bin1` 的 `fd`、`bk` 是重合的。由于我们只会使用 `fd` 和 `bk` 来索引链表，所以该重合部分的数据其实记录的是 `bin1` 的 `fd`、`bk`。 也就是说，虽然后一个 `bin` 和前一个 `bin` 共用部分数据，但是其实记录的仍然是前一个 `bin` 的链表数据。通过这样的复用，可以节省空间。

数组中的 `bin` 依次如下

1. 第一个为 unsorted bin，字如其面，这里面的 `chunk` 没有进行排序，存储的 `chunk` 比较杂。
2. 索引从 2 到 63 的 bin 称为 small bin，同一个 small bin 链表中的 `chunk` 的大小相同。两个相邻索引的 small bin 链表中的 `chunk` 大小相差的字节数为 **2 个机器字长**，即 32 位相差 8 字节，64 位相差 16 字节。
3. small bins 后面的 bin 被称作 large bins。large bins 中的每一个 bin 都包含一定范围内的 chunk，其中的 chunk 按 fd 指针的顺序从大到小排列。相同大小的 chunk 同样按照最近使用顺序排列。

    chunk_size = 2 \* SIZE_SZ \* index
    - SIZE_SZ = 机器字长：32 位 = 4，64 位 = 8
    - index 就是 bin 的下标
        - bin[2]：2_8_2 = 32（64 位）
        - bin[3]：2_8_3 = 48（64 位） 
        - 相邻索引差：`2 * SIZE_SZ`，也就是**2 个机器字长**
        - 32 位：2×4=8
        - 64 位：2×8=16
    这个公式专门用来算 smallbin 对应的 chunksize


此外，上述这些 bin 的排布都会遵循一个原则：**任意两个物理相邻的空闲 chunk 不能在一起**。

需要注意的是，并不是所有的 `chunk` 被释放后就立即被放到 bin 中。ptmalloc 为了提高分配的速度，会把一些小的 `chunk` **先**放到 fast bins 的容器内。**而且，fastbin 容器中的 `chunk` 的使用标记总是被置位的，所以不满足上面的原则。**

##### Fast Bin

```C
#define FASTBIN_CONSOLIDATION_THRESHOLD (65536UL)
```

大多数程序经常会申请以及释放一些比较小的内存块。
如果将一些较小的 `chunk` 释放之后发现存在与之相邻的空闲的 `chunk` 并将它们进行合并，那么当下一次再次申请相应大小的 `chunk` 时，就需要对 `chunk` 进行分割，这样就大大降低了堆的利用效率。**因为我们把大部分时间花在了合并、分割以及中间检查的过程中。
**因此，ptmalloc 中专门设计了 fast bin，对应的变量就是 malloc state 中的 `fastbinsY`

为了更加高效地利用 `fast bin`，`glibc` 采用`单向链表`对其中的每个 `bin` 进行组织，并且**每个 `bin` 采取 `LIFO` 策略**，最近释放的 `chunk` 会更早地被分配，所以会更加适合于局部性。
也就是说，当用户需要的 `chunk` 的大小小于 `fastbin` 的最大大小时，`ptmalloc` 会首先判断 fastbin 中相应的 bin 中是否有对应大小的空闲块，如果有的话，就会直接从这个 bin 中获取 chunk。如果没有的话，ptmalloc 才会做接下来的一系列操作。

默认情况下（**32 位系统为例**）， fastbin 中默认支持最大的 `chunk` 的数据空间大小为 64 字节。但是其可以支持的 chunk 的数据空间最大为 80 字节。除此之外， fastbin 最多可以支持的 bin 的个数为 10 个，从数据空间为 8 字节开始一直到 80 字节（注意这里说的是数据空间大小，也即除去 `prev_size` 和 `size` 字段部分的大小）

**需要特别注意的是，fastbin 范围的 `chunk` 的 `inuse` 始终被置为 `1`。因此它们不会和其它被释放的 `chunk` 合并。**

但是当释放的 `chunk` 与该 `chunk` 相邻的空闲 `chunk` 合并后的大小大于 FASTBIN_CONSOLIDATION_THRESHOLD 时，内存碎片可能比较多了，我们就需要把 fast bins 中的 chunk 都进行合并，以减少内存碎片对系统的影响。

##### Small Bin

small bins 中每个 `chunk` 的大小与其所在的 bin 的 index 的关系为：chunk_size = 2 * SIZE_SZ \*index，具体如下

|下标|SIZE_SZ=4（32 位）|SIZE_SZ=8（64 位）|
|---|---|---|
|2|16|32|
|3|24|48|
|4|32|64|
|5|40|80|
|x|2\*4\*x|2\*8\*x|
|63|504|1008|

small bins 中一共有 62 个循环双向链表，每个链表中存储的 `chunk` 大小都一致。比如对于 32 位系统来说，下标 2 对应的双向链表中存储的 `chunk` 大小为均为 16 字节。每个链表都有链表头结点，这样可以方便对于链表内部结点的管理。此外，**small bins 中每个 bin 对应的链表采用 FIFO 的规则**，所以同一个链表中先被释放的 `chunk` 会先被分配出去。

**或许，大家会很疑惑，那 fastbin 与 small bin 中 `chunk` 的大小会有很大一部分重合啊，那 small bin 中对应大小的 bin 是不是就没有什么作用啊？** 其实不然，fast bin 中的 `chunk` 是有可能被放到 small bin 中去的

##### Large Bin

large bins 中一共包括 63 个 bin，每个 bin 中的 `chunk` 的大小不一致，而是处于一定区间范围内。此外，这 63 个 bin 被分成了 6 组，每组 bin 中的 `chunk` 大小之间的公差一致，具体如下：

|组|数量|公差|
|---|---|---|
|1|32|64B|
|2|16|512B|
|3|8|4096B|
|4|4|32768B|
|5|2|262144B|
|6|1|不限制|

这里我们以 32 位平台的 large bin 为例，第一个 large bin 的起始 `chunk` 大小为 512 字节，位于第一组，所以该 bin 可以存储的 `chunk` 的大小范围为 [512,512+64)。

关于 large bin 的宏如下，这里我们以 32 位平台下，第一个 large bin 的起始 `chunk` 大小为例，为 512 字节，那么 512>>6 = 8，所以其下标为 56+8=64。

##### Unsorted Bin

unsorted bin 可以视为空闲 `chunk` 回归其所属 bin 之前的缓冲区。

unsorted bin 处于我们之前所说的 bin 数组下标 1 处。故而 unsorted bin 只有一个链表。unsorted bin 中的空闲 `chunk` 处于乱序状态，主要有两个来源

- 当一个较大的 `chunk` 被分割成两半后，如果剩下的部分大于 MINSIZE，就会被放到 unsorted bin 中。
- 释放一个不属于 fast bin 的 chunk，并且该 `chunk` 不和 top `chunk` 紧邻时，该 `chunk` 会被首先放到 unsorted bin 中。关于 top `chunk` 的解释，请参考下面的介绍。

此外，Unsorted Bin 在使用的过程中，采用的遍历顺序是 FIFO 。

#### Top Chunk

程序第一次进行 malloc 的时候，heap 会被分为两块，一块给用户，剩下的那块就是 top chunk。其实，所谓的 top `chunk` 就是处于当前堆的物理地址最高的 chunk。这个 `chunk` 不属于任何一个 bin，它的作用在于当所有的 bin 都无法满足用户请求的大小时，如果其大小不小于指定的大小，就进行分配，并将剩下的部分作为新的 top chunk。否则，就对 heap 进行扩展后再进行分配。在 main arena 中通过 sbrk 扩展 heap，而在 thread arena 中通过 mmap 分配新的 heap。

需要注意的是，top `chunk` 的 prev_inuse 比特位始终为 1，否则其前面的 chunk 就会被合并到 top chunk 中。

**初始情况下，我们可以将 unsorted `chunk` 作为 top chunk。**

#### last remainder

在用户使用 malloc 请求分配内存时，ptmalloc2 找到的 `chunk` 可能并不和申请的内存大小一致，这时候就将分割之后的剩余部分称之为 last remainder `chunk` ，unsort bin 也会存这一块。top `chunk` 分割剩下的部分不会作为 last remainder.

### 宏观结构——包含堆的宏观信息，可以通过这些数据结构索引堆的基本信息

#### arena

在我们之前介绍的例子中，无论是主线程还是新创建的线程，在第一次申请内存时，都会有独立的 arena。那么会不会每个线程都有独立的 arena 呢？下面我们就具体介绍。

##### arena 数量 

对于不同系统，arena 数量的约束如下

```C
For 32 bit systems:
      Number of arena = 2 * number of cores. 
For 64 bit systems:
      Number of arena = 8 * number of cores.
```

显然，不是每一个线程都会有对应的 arena。至于为什么 64 位系统，要那么设置，我也没有想明白。此外，因为每个系统的核数是有限的，当线程数大于核数的二倍（超线程技术）时，就必然有线程处于等待状态，所以没有必要为每个线程分配一个 arena。

##### arena 分配规则 

**待补充**

##### 区别

与 thread 不同的是，main_arena 并不在申请的 heap 中，而是一个全局变量，在 libc.so 的数据段。

#### heap_info
程序刚开始执行时，每个线程是没有 heap 区域的。当其申请内存时，就需要一个结构来记录对应的信息，而 heap_info 的作用就是这个。而且当该 heap 的资源被使用完后，就必须得再次申请内存了。此外，一般申请的 heap 是不连续的，因此需要记录不同 heap 之间的链接结构。

**该数据结构是专门为从 Memory Mapping Segment 处申请的内存准备的，即为非主线程准备的。**

主线程可以通过 sbrk() 函数扩展 program break location 获得（直到触及 Memory Mapping Segment），只有一个 heap，没有 heap_info 数据结构。

heap_info 的主要结构如下
```C
#define HEAP_MIN_SIZE (32 * 1024) 
#ifndef HEAP_MAX_SIZE 
# ifdef DEFAULT_MMAP_THRESHOLD_MAX 
# define HEAP_MAX_SIZE (2 * DEFAULT_MMAP_THRESHOLD_MAX) 
# else 
# define HEAP_MAX_SIZE (1024 * 1024) /* must be a power of two */ 
# endif #endif
typedef struct _heap_info 
{ 
    mstate ar_ptr; /* Arena for this heap. */ 
    struct _heap_info *prev; /* Previous heap. */ 
    size_t size; /* Current size in bytes. */ 
    size_t mprotect_size; /* Size in bytes that has been mprotected PROT_READ|PROT_WRITE. */        /* Make sure the following data is properly aligned, particularly that sizeof      
    (heap_info) + 2 * SIZE_SZ is a multiple of MALLOC_ALIGNMENT. */ 
    char pad[-6 * SIZE_SZ & MALLOC_ALIGN_MASK]; 
} heap_info;
```

该结构主要是描述堆的基本信息，包括

- 堆对应的 arena 的地址
- 由于一个线程申请一个堆之后，可能会使用完，之后就必须得再次申请。因此，一个线程可能会有多个堆。prev 即记录了上一个 heap_info 的地址。这里可以看到每个堆的 heap_info 是通过单向链表进行链接的。
- size 表示当前堆的大小
- 最后一部分确保对齐

#### malloc_state

该结构用于管理堆，记录每个 `arena` 当前申请的内存的具体状态，比如说是否有空闲 chunk，有什么大小的空闲 chunk 等等。无论是 `thread arena` 还是 `main arena`，它们都只有一个 `malloc state` 结构。由于 `thread` 的 `arena` 可能有多个，`malloc state` 结构会在最新申请的 `arena` 中。

**注意，main arena 的 malloc_state 并不是 heap segment 的一部分，而是一个全局变量，存储在 libc.so 的数据段。**

其结构如下

```C
struct malloc_state {
    /* Serialize access.  */
    __libc_lock_define(, mutex);      
    
    /* Flags (formerly in max_fast).  */     
    int flags; 

    /* Fastbins */   
    mfastbinptr fastbinsY[ NFASTBINS ];      
    
    /* Base of the topmost chunk -- not otherwise kept in a bin */     
    mchunkptr top;      
    
    /* The remainder from the most recent split of a small request */    
     mchunkptr last_remainder;    
     
    /* Normal bins packed as described above */     
    mchunkptr bins[ NBINS * 2 - 2 ];      
    
    /* Bitmap of bins, help to speed up the process of determinating 
    if a given bin is definitely empty.*/     
    unsigned int binmap[ BINMAPSIZE ];      
    
    /* Linked list, points to the next arena */     
    struct malloc_state *next;      
    
    /* Linked list for free arenas.  Access to this field is serialized       
    by free_list_lock in arena.c.  */     
    struct malloc_state *next_free;    
      
    /* Number of threads attached to this arena.  0 if the arena is on        
    the free list.  Access to this field is serialized by        
    free_list_lock in arena.c.  */     
    INTERNAL_SIZE_T attached_threads;      
    
    /* Memory allocated from the system in this arena.  */     
    INTERNAL_SIZE_T system_mem;     
    INTERNAL_SIZE_T max_system_mem; 
};
```

- __libc_lock_define(, mutex);
    
    - 该变量用于控制程序串行访问同一个分配区，当一个线程获取了分配区之后，其它线程要想访问该分配区，就必须等待该线程分配完成后才能够使用。
- flags
    
    - flags 记录了分配区的一些标志，比如 bit0 记录了分配区是否有 `fast bin chunk` ，bit1 标识分配区是否能返回连续的虚拟地址空间。具体如下

```C
/*    FASTCHUNKS_BIT held in max_fast indicates that there are probably    some fastbin chunks. It is set true on entering a chunk into any    fastbin, and cleared only in malloc_consolidate.    The truth value is inverted so that have_fastchunks will be true    upon startup (since statics are zero-filled), simplifying    initialization checks. 
 */  

#define FASTCHUNKS_BIT (1U)  

#define have_fastchunks(M) (((M)->flags & FASTCHUNKS_BIT) == 0) 
#define clear_fastchunks(M) catomic_or(&(M)->flags, FASTCHUNKS_BIT) 
#define set_fastchunks(M) catomic_and(&(M)->flags, ~FASTCHUNKS_BIT)  

/*    NONCONTIGUOUS_BIT indicates that MORECORE does not return contiguous    regions.  Otherwise, contiguity is exploited in merging together,    when possible, results from consecutive MORECORE calls.    The initial value comes from MORECORE_CONTIGUOUS, but is    changed dynamically if mmap is ever used as an sbrk substitute. 
 */  

#define NONCONTIGUOUS_BIT (2U)  

#define contiguous(M) (((M)->flags & NONCONTIGUOUS_BIT) == 0) 
#define noncontiguous(M) (((M)->flags & NONCONTIGUOUS_BIT) != 0) 
#define set_noncontiguous(M) ((M)->flags |= NONCONTIGUOUS_BIT) 
#define set_contiguous(M) ((M)->flags &= ~NONCONTIGUOUS_BIT) 

 /* ARENA_CORRUPTION_BIT is set if a memory corruption was detected on the    arena.  Such an arena is no longer used to allocate chunks.  Chunks    allocated in that arena before detecting corruption are not freed.  */ 

#define ARENA_CORRUPTION_BIT (4U)  
#define arena_is_corrupt(A) (((A)->flags & ARENA_CORRUPTION_BIT))
#define set_arena_corrupt(A) ((A)->flags |= ARENA_CORRUPTION_BIT)
```

- fastbinsY[NFASTBINS]
    - 存放每个 fast `chunk` 链表头部的指针
- top
    - 指向分配区的 top chunk
- last_reminder
    - 最新的 `chunk` 分割之后剩下的那部分
- bins
    - 用于存储 unstored bin，small bins 和 large bins 的 `chunk` 链表。
- binmap
    - ptmalloc 用一个 bit 来标识某一个 bin 中是否包含空闲 `chunk` 。

## 深入Ptmalloc2的实现 

### 深入理解堆的实现

仔细想一下，任何堆的实现都需要从以下两个角度考虑相应的问题

- 宏观角度
    - 创建堆
    - 堆初始化
    - 删除堆
- 微观角度
    - 申请内存块
    - 释放内存块

当然，这些都是比较高层面的想法，不同的堆的底层实现会有所不同。

### tcache
tcache 是 glibc 2.26 (ubuntu 17.10) 之后引入的一种技术，目的是提升堆管理的性能。但提升性能的同时舍弃了很多安全检查，也因此有了很多新的利用方式。

#### 相关结构体 

tcache 引入了两个新的结构体，`tcache_entry` 和 `tcache_perthread_struct`。

这其实和 fastbin 很像，但又不一样。

##### tcache_entry

```C
typedef struct tcache_entry 
{ 
    struct tcache_entry *next; 
} tcache_entry;
```

`tcache_entry` 用于链接空闲的 chunk 结构体，其中的 `next` 指针指向下一个大小相同的 chunk。

需要注意的是这里的 next 指向 chunk 的 user data，而 fastbin 的 fd 指向 chunk 开头的地址。

而且，tcache_entry 会复用空闲 chunk 的 user data 部分。

##### tcache_perthread_struct

```C
typedef struct tcache_perthread_struct 
{ 
  char counts[TCACHE_MAX_BINS]; 
  tcache_entry *entries[TCACHE_MAX_BINS]; 
} tcache_perthread_struct;

# define TCACHE_MAX_BINS 64 

static __thread tcache_perthread_struct *tcache = NULL;
```

每个 thread 都会维护一个 `tcache_perthread_struct`，它是整个 tcache 的管理结构，一共有 `TCACHE_MAX_BINS` 个计数器和 `TCACHE_MAX_BINS`项 tcache_entry，其中

- `tcache_entry` 用单向链表的方式链接了相同大小的处于空闲状态（free 后）的 chunk，这一点上和 fastbin 很像。
- `counts` 记录了 `tcache_entry` 链上空闲 chunk 的数目，每条链上最多可以有 7 个 chunk

### 基础操作

#### unlink

unlink 用来将一个双向链表（只存储空闲的 chunk）中的一个元素取出来，可能在以下地方使用

- malloc
    - 从恰好大小合适的 large bin 中获取 chunk。
        - **这里需要注意的是 fastbin 与 small bin 就没有使用 unlink，这就是为什么漏洞会经常出现在它们这里的原因。**
        - 依次遍历处理 unsorted bin 时也没有使用 unlink 。
    - 从比请求的 chunk 所在的 bin 大的 bin 中取 chunk。
- free
    - 后向合并，合并物理相邻低地址空闲 chunk。
    - 前向合并，合并物理相邻高地址空闲 chunk（除了 top chunk）。
- malloc_consolidate
    - 后向合并，合并物理相邻低地址空闲 chunk。
    - 前向合并，合并物理相邻高地址空闲 chunk（除了 top chunk）。
- realloc
    - 前向扩展，合并物理相邻高地址空闲 chunk（除了 top chunk）。













