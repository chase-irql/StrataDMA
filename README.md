> This README was written by an AI assistant.

# StrataDMA

StrataDMA is a C++17 library for inspecting Windows memory from a 64-bit Windows or Linux host. It wraps the MemProcFS API (VMMDLL) and uses LeechCore to access a memory image or a DMA device. Use it to enumerate processes, inspect Windows objects, and analyze captured bytes on systems you are authorized to examine :).

## Build and test

Use CMake 3.20 or newer and a 64-bit C++17 toolchain. Run the commands from the repository root. The default build produces the `strata_dma` static library, the `strata_dma_example` executable, and six hardware-independent test suites.

### Windows x64

With Visual Studio C++ Build Tools and a Windows SDK installed, use a Visual Studio CMake generator:

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

The repository includes the x64 import libraries. To run an application that uses the native backend, place compatible `vmm.dll` and `leechcore.dll` beside the executable, together with any device or symbol support files your setup needs. CMake copies the bundled `info.db` beside the Windows example. The mock tests run without the runtime DLLs. The [Visual Studio solution](StrataDMA/StrataDMA.sln) also builds the example with the v143 toolset. [Upstream runtime downloads](https://github.com/ufrisk/MemProcFS/releases)

### Linux

Install a C++17 compiler, CMake, Ninja, and the USB runtime dependency (`libusb1` on Fedora). Unpack a compatible MemProcFS release and set `STRATA_DMA_RUNTIME_DIR` to the directory containing both `vmm.so` and `leechcore.so`. The [CI workflow](.github/workflows/tests.yml) records the Fedora packages, runtime archive, and checksum used by the project.

```bash
export STRATA_DMA_RUNTIME_DIR=/opt/memprocfs
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

When running a native application, make the runtime directory available to the dynamic loader, for example through `LD_LIBRARY_PATH`. Keep the matching database and required plugins with the runtime. For a mock-only build without the shared libraries, configure with `-DSTRATA_DMA_BUILD_EXAMPLE=OFF -DSTRATA_DMA_LINK_RUNTIME=OFF`.

## Use the library

If the checkout is at `vendor/StrataDMA` in a CMake project, link the public target to your executable. It supplies the include path, compile definitions, and native link dependencies. Define your executable target (here, `inspect_image`) before the link command.

```cmake
set(STRATA_DMA_BUILD_EXAMPLE OFF CACHE BOOL "")
set(STRATA_DMA_BUILD_TESTS OFF CACHE BOOL "")
add_subdirectory(vendor/StrataDMA)
target_link_libraries(inspect_image PRIVATE StrataDMA::StrataDMA)
```

For a manual installation, run `cmake --install build --config Release --prefix package` after building the standalone project. This stages the static library, public headers, and license notices. On Windows it also stages the import libraries and `info.db`.

This program takes the path to a Windows physical memory image supported by MemProcFS and prints the processes recorded as running in that image. Enumeration works as soon as the session is initialized.

```cpp
#include <iostream>
#include <vector>
#include "StrataDMA/DMA.hpp"

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Usage: inspect_image <memory-image>\n";
        return 2;
    }

    DMA dma;
    DMAInitializationOptions options;
    options.device = argv[1];
    options.useMemoryMap = false;

    if (auto opened = dma.Initialize(options); !opened) {
        std::cerr << opened.message << '\n';
        return 1;
    }

    std::vector<DMAProcessInfo> processes;
    if (auto listed = dma.GetProcesses(processes); !listed) {
        std::cerr << listed.message << '\n';
        return 1;
    }
    for (const auto& process : processes) {
        std::cout << process.pid << '\t' << process.name << '\n';
    }
}
```

`GetProcesses(output)` preserves enumeration errors and excludes retained terminated records. `FindProcessIds(name)` returns all running matches. When several processes share a name, select a PID from the list and use `Attach(pid)` for operations on its main module. `GetProcessInfo(pid)` can also retrieve metadata for a retained record when the backend has it.

For a DMA device, `DMAInitializationOptions` defaults to `fpga://algo=0` with physical memory mapping enabled. An empty `memoryMapPath` makes the library generate a fresh `mmap.txt` in the host's temporary directory. By default it retries without a map if preparation or mapped initialization fails. Set `fallbackWithoutMemoryMap = false` when the map is required.

## Inspection APIs

| Task | Entry points and behavior |
| --- | --- |
| Inspect Windows objects | `Inspect` returns paged tables for threads, call stacks, handles, heaps, network endpoints, services, drivers, devices, kernel objects, pool allocations, and unloaded modules. |
| Examine process and module metadata | Read the native or WoW64 process environment block, enumerate modules and PE sections, inspect imports and exports, and resolve PDB symbols. Process monitoring can report exits and reattach when a process returns. |
| Read memory | `ProcessContext(pid)` and `KernelContext(sessionPid)` bind operations to an address space. A scatter batch groups transfers and reports each request's result. A frame context reuses bytes already captured during an update. The library also exposes explicit write operations. |
| Compare captures | `CaptureSnapshot` and `DiffSnapshots` report changed bytes for captures with the same PID, base address, and length. `TraceChain` retains the address and transfer result for each pointer hop. |
| Analyze bytes and PE images | Scan buffers or module sections with compiled patterns, extract ASCII or UTF-16LE strings, and inspect VAD/PTE memory regions. `DumpModule` reconstructs a PE from memory. `InspectLoadedImage` reads headers and relocations from a saved PE in mapped layout, where file offsets correspond to RVAs. |
| Read registry and forensic data | Enumerate registry hives, keys, and values. Use the MemProcFS virtual file system (VFS) for provider files and completed forensic timelines. |
| Inspect the acquisition session | Retrieve or export physical memory ranges. The library also supports bounded recovery of a process's directory table base (DTB) and records the outcome of each candidate it tests. |
| Sample input state | Experimental keyboard, cursor, and Xbox controller polling depends on the target Windows build and driver layout. |

### Reading results

- **Memory transfers.** Check `DMAOperationResult` or `DMAResult<T>` before using the value. A partial transfer records the requested and transferred byte counts. Normal and scatter reads bypass VMMDLL's data cache. A frame context can still serve a later read from its own captured block. Keep scatter buffers alive until `Execute()` returns.
- **Inspection tables.** Process queries accept a PID or use the current attachment. System queries use PID zero and work without an attachment. `sourceTotal` counts recovered rows before text filtering, `total` counts matches, and `rows` contains the requested page. Check the operation status to distinguish an unavailable map from a successful empty result. `DMAInspectionKinds` lists the accepted query names.
- **Timelines.** Enable plugins with `initializePlugins = true` at startup or call `InitializePlugins()` on an open session. `ReadTimeline` reads a timeline already prepared by MemProcFS. Resume with `nextOffset` until `endOfFile`, including when a filtered page contains no events.
- **Offline analysis.** `ExtractStrings`, `ScanBufferAdvanced`, and `InspectLoadedImage` work without a device session. When extracting strings across contiguous chunks, retain the tail starting at `consumedBytes`. For a saved PE with known gaps, pass the missing ranges and check `relocationsComplete` before using the relocation data.

The [public API](StrataDMA/StrataDMA/StrataDMA/DMA.hpp), [query and result types](StrataDMA/StrataDMA/StrataDMA/DMA.Types.hpp), and [memory contexts](StrataDMA/StrataDMA/StrataDMA/DMA.Context.hpp) define signatures, defaults, and buffer lifetimes.

## Tests and example modes

CTest uses an injectable `IVmmBackend`. The six suites cover lifecycle and memory, scatter and frame reads, scanning and analysis, system inspection and recovery, registry and VFS, and module dumping. To run one suite, add a label such as `-L scatter` to the CTest command above. The [test sources](StrataDMA/StrataDMA/tests) include partial transfers, malformed inputs, and backend failures.

The [example executable](StrataDMA/StrataDMA/main.cpp) supports three modes:

| Invocation | What it runs |
| --- | --- |
| `strata_dma_example --self-test` | A finite pattern-scanning check on a built-in byte buffer. |
| `strata_dma_example --hardware-test [process.exe]` | A finite acquisition check that reads target memory. It defaults to `explorer.exe`, checks attachment, memory reads, and maps, and reports optional PEB and VFS checks as warnings on failure. |
| `strata_dma_example` | An interactive input-polling demo. |

## License

StrataDMA is licensed under the [GNU Affero General Public License v3](LICENSE). The vendored VMMDLL 5.16.5 and LeechCore 2.17 headers and associated files retain their upstream licenses. [Third-party notices](THIRD_PARTY_NOTICES.txt)
