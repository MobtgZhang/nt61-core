# Windows 7 SP1 first-logon reference capture

These inputs belong to a newly created, disposable reference VM. The answer file partitions its virtual disk zero, installs image 4 from the original zh-CN Ultimate x64 SP1 ISO, creates a reference administrator, and launches the collector at first logon. It selects a Work network and Ask Later for update protection. It adds no optional components or service configuration overrides.

Attach `Autounattend.xml` and `collect.ps1` on a FAT floppy as `A:`. Provide a removable FAT output disk labelled `REFOUT`; the collector discovers its drive letter rather than assuming one. Use an isolated QEMU user network with `restrict=on` and an e1000 adapter. The measured setup used a PC machine, two Westmere vCPUs, 2 GiB RAM, IDE system disk and standard VGA. The additional output disk uses the inbox USB mass-storage driver.

After waiting 120 seconds, the collector exports WMI operating-system, service, driver and adapter information, saves SYSTEM and SOFTWARE hives, writes a completion marker, then shuts down the VM. Copy the outputs only after shutdown. Preserve these two inputs alongside the outputs so their hashes can be audited. A completed capture has `COMPLETE.txt` and no `ERROR.txt`.

If the setup does not launch the first-logon command, run `powershell -NoProfile -ExecutionPolicy Bypass -File A:\collect.ps1` from an elevated console on the newly installed desktop. The 2026-11-17 capture used this fallback and selected Work in the first-network dialog. No service configuration was changed. The delay is measured from collector invocation, not from a guaranteed desktop-ready timestamp.

Import using:

```sh
python3 scripts/import-win7-services.py /path/to/capture/SYSTEM \
  --mui-directory /path/to/original/zh-CN \
  --source-iso /path/to/cn_windows_7_ultimate_with_sp1_x64_dvd_u_677408.iso \
  --installed-capture /path/to/capture
```

Use the same arguments with `scripts/test-win7-service-baseline.py` to verify the inventory. The importer requires a measured SP1 build 7601 and an exact service-identity match between WMI and the saved hive. Reference runtime states stay in the source evidence; generated SCM definitions contain configuration only. Runtime state still depends on the project's actual service backends.
