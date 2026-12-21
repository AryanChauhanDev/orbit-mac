# Local live monitoring preview

The development monitor is a separate read-only Mac process. The LaunchAgent template remains inactive until configured with a private source directory, a Python interpreter and the intended home. Starting the UI does not start or stop the worker. Only one worker can hold the home-specific lock.

The worker samples Mach host CPU ticks, accessible process counters, VM counters, swap, memory pressure, volume availability, physical en-interface traffic and its own resource usage every second. CPU percentages for individual processes use one core as 100%. The dashboard lists the five busiest readable PIDs. It omits names, arguments and file contents. A process with inaccessible counters is retried after 15 seconds. System RAM shows total minus free pages, including reclaimable memory. Delay measures timer scheduling lag. Neither quantity is an application latency benchmark.

IOKit and thermal readings run on a separate thread. A device without a usable reading displays as unavailable. The power estimate uses the monitor's sampled process energy counter. System load comes from the battery controller. Raw temperature is unavailable. The GUI polls only when visible, keeps 60 samples in memory, and hides results older than three seconds. A discontinuity resets cumulative rates. Full history, diagnosis and action endpoints retain their separate refresh cycles.

## Safety and effectiveness

The only live adjustment changes the worker's own sensor interval. Above 0.1% of a core with more than 0.03% from device probes over 60 samples, the worker tests a five-second interval. It reverts unless total CPU falls and probe CPU falls by more than 25% in the following 60 samples. A failed trial increases the cooldown. Pause, lost readings and time discontinuities reset the trial. The worker saves the last 24 decisions in a private JSON journal. No application termination, cleanup, VM control or security changes are authorized through this interface.

## Open verification

The UI and monitor are separate from the frozen hosted candidate. Verification still requires sustained budget compliance, natural sleep and login recovery, device-specific sensor validation and whole-device battery evidence. Timing trials are observational and can be affected by unrelated workloads. A retained lower probe cost cannot establish an improvement to unrelated applications.

## Other safety changes in this source candidate

Scheduled orphan scans only report candidates. An explicit request using `--self-heal --rule orphan_process_sweep --confirm` is required to signal them. Orbit rechecks the process start time, command, parent and activity immediately before signaling. Matching a tool name in an argument does not make the caller eligible. A successful signal by itself does not establish process exit.

Lima cleanup requires independent evidence that the VM, controller and emulator are inactive. A timeout or ambiguous response blocks cleanup. Cleanup receipts separate the logical size removed from the observed change in free volume space. Audit write failures are reported to the caller.
