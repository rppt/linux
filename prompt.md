= Objective

Our goal is to understand perormance implications of various approaches for
initialization of Kexec Handover data structures in the Linux kernel.

= Current state

When a kernel is kexeced with Kexec HandOver (KHO) enabled, it must not touch
the data preserved by the previous kernel instance. The preserved data is
desribed by kho_radix_tree data structure. During early boot the kexeced kernel
exclusively used MEMBLOCK_KHO_SCRATCH areas for early memory allocations. At
the point when memblock is about to transfer the free memory to the buddy page
allocator, KHO makes sure to memblock_reserve() all the preserved memory.

Such sequencing poses a limitation for usage of hugetlb. Hugetbl must reserve
large ranges of physically contiguous memory early at boot. This reservation
happens before KHO parses the preserved memory structure and ensures that all
preserved memory is memblock_reserve()ed.

= Suggested update

It is possible to move parsing of KHO radix tree and reservation of the
preserved memory in memblock before the initialization of hugetlb. With this,
memblock can use any free memory and not only MEMBLOCK_KHO_SCRATCH to allocate
hugetlb pools.  However, reserving preserved memory earlier implies that kho
radix tree should be traversed twice: first time to reserve the memory and the
second time to reconstruct memory map. Another potential issue is that
reserving preserved memory increases memblock.reserved array and this will slow
down all memblock allocations.

= Performance evaluation

* Use lib/test_kho.c test as the basis for the performance evaluation.
* Modify the test so that it will create worst case distribution of preserved
memory:
  - call the test init from mm_core_init()
  - allocate several large contiguous ranges from memblock
  - preserve every second page from these ranges (page 0, page 2, page 4 etc)
  - free the remaining pages (page 1, page 2, page 3 etc)
* add time measurment instrumentation to kho radix tree parsing
* add time measurment instrumentation to memblock allocator. Only count the
  accumulated allocation time.
* memblock and kho radix tree timings should be printed into the kernel log
* check overall time up to the point the memory management is completely
  initialized
  - with CONFIG_DEFERRED_STRUCT_PAGE_INIT disabled capture the end of
    mm_core_init() function
  - with CONFIG_DEFERRED_STRUCT_PAGE_INIT enabled capture the end of deffered
    initialization of the memory map

= Testing enviroment
* Look at tools/testing/selftests/kho/vmtest.sh for an example how to run a KHO
  sequence
* DONT USE virtio-ng
* Run the tests in a VM with 8 cpus and 2 NUMA nodes of 16GB each
* Keep kernel log of each boot
* First make sure that the modified test_kho does what we need.
* Then run it with timing instrumentation for 10 times to craate the baseline
  measurements
* After creating the baseline, modify kho initialization so that it will
  reserve preserved memory before initialization of hugetlb and will switch
  memblock from scratch-only mode to normal
* Run 10 timing tests
* Create human-readable document with the results

Let's update out timing measurements. We are going to restructure commits order
and adjust how instrumentation is implemented.

The commit order should be:

* change vmtest.sh to run the VM with 32G or ram. This MUST BE the only change
  in the first commit; no need to pass parameters to test_kho, the defaults of
  2 ranges 1G each are fine
* add instrumentation to mm_init, each measurement MUST BE in a separate commit:
  - measure time from the beginning of mm_core_init_early() until the end
    mm_core_init(); there is no multithreading at this point, it's safe to use
    file global static variables
  - measure time required to traverse kho radix tree
  - measure cumulative time it takes to perform memblock_reserve()
  - measure cumulative time it takes to traverse memblock arrays in
    __next_mem_range(); since we are running with a single node, using file
    global static variable is safe
  - measure time required to perform deferred_init_memmap()
* add modifictions we made to test_kho to allocate memory from memblock; use
  the version as of commit 16953a179ed0 ("dev: test_kho: don't free pages that
  are not going to be preserved")
* add changes that split kho_mem_retrieve() for two passes:
  - the first pass only does memblock_reserve()
  - the second pass only updates struct page

Each commit should have *VERY CONCISE* commit message prefixed with "dev:
<module>".

After the code is restrucured, run measurements for the following cases:
* pre-baseline: measure times *BEFORE* changes to test_kho
* baseline: measure times WITH test_kho changes BUT WITHOUT splitting the
  kho_mem_retrieve()
* under test: measure times after splitting kho_mem_retrieve()

* Create human-readable document with the results

We are going to run the same experiments but with different changes to kho.
Instead of splitting kho_mem_retrieve() we are going to apply the patches that
schange the way kho scratch is handled:
https://lore.kernel.org/all/20260429133928.850721-1-pratyush@kernel.org

First step: revert commit that splits kho_mem_retrieve()
Second step: apply patches from
https://lore.kernel.org/all/20260429133928.850721-1-pratyush@kernel.org. Use
'b4 shazam', resolve conflicts as you go and use 'git am --continue' when
conflicts are resolved. Make sure to build the kernel before commiting conflict
resolution.
Third step: rerun the timing tests and generate v3 summary.