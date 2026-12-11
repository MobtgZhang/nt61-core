# Accounts, Explorer namespaces, network and sound

The visual reference is Windows 7 Ultimate SP1 x64 (6.1.7601) at 96 DPI.
The shell uses the bundled Windows 7 AuthUX, user pictures, ICO resources and
WAV files. This describes the implemented NT61 paths, not full Windows 7
compatibility.

## Accounts and switching

Control Panel has eight categories and a User Accounts applet. The applet
enumerates actual local interactive accounts, creates accounts and profile
directories, changes account type, enables/disables accounts, selects bundled
pictures, and changes the current user's password after verifying the old one.
Account mutations cross the kernel authorization boundary. The built-in
Administrator cannot be disabled or demoted, and users cannot disable their
own account.

Switch User renders the enabled accounts as portrait tiles, with paging when
needed. Authentication changes Explorer's primary token. The shell retains
other users' windows and restores them when that user signs in again. A fresh
Explorer resolves its identity from the authenticated token before projecting
profile folders; it does not assume Administrator. SAM initialization runs
after the persistent hive is mounted on both kernel entry paths. Successful
account changes require a mounted-volume write and flush.

The credential overlay is NT61's salted SHA-256 representation, not the
native Windows SAM/LSA/NTLM format. The current credential UI accepts ASCII
passwords up to 32 bytes. Rename, deletion, administrator password reset and
domain accounts are not implemented. The private desktop session model is
not a complete Windows multi-session isolation implementation.

## Explorer and Control Panel

Computer enumerates actual mounted volumes and paints glossy blue capacity
bars, changing to red for low space. Favorites resolves the active user's
Desktop, Downloads and Recent folders. Libraries resolves Documents, Music,
Pictures and Videos. Their headings and address-bar names are navigable;
virtual headings are never treated as writable filesystem directories.
Network is a namespace, with an explicit discovery-unavailable explanation;
SMB browsing and network discovery are not implemented.

Control Panel categories open the available System, account, network, sound,
display, application and accessibility pages. Network information comes from
the live interfaces; sound comes from the PCM endpoint. The category icons
select the original 32-bit ICO frame rather than a same-sized 16-color fallback.
`scripts/generate-shell-theme.py` records the source and output hashes.

Control Panel is incomplete. Personalization and clock configuration remain
limited; Programs and Features, Windows Update, firewall policy, full Device
Manager, power plans and the complete Windows accessibility settings are not
implemented. A category link or a service name does not establish that its
Windows backend exists.

## Networking

The normal x86-64 QEMU launch attaches a VirtIO NIC to QEMU user networking.
The host supplies NAT; the guest does not implement an Internet Connection
Sharing/NAT router. `QEMU_NET_MODE=bridge` selects the explicit bridge path,
and `QEMU_NET_MODE=none` disables networking. `QEMU_NIC=e1000` or `rtl8139`
selects the other supported virtual adapters.

The guest performs real DHCP discovery/request/acknowledgment, publishes the
received address, subnet, gateway and DNS server, handles renewals, and sends
and receives Ethernet/ARP/IPv4/ICMP/UDP packets. The tested command paths are:

```text
ping -n 1 10.0.2.2
nslookup localhost
certutil -urlcache -split -f http://10.0.2.2:PORT/probe tcp.txt
type tcp.txt
```

The bounded HTTP downloader uses an actual TCP connection, including data
acknowledgments and FIN. Its current limits are HTTP status 200, 10 seconds,
4 MiB body and 16 KiB headers. HTTPS, chunked encoding, redirects, IPv6 and
complete Winsock compatibility are not supported. Address configuration is
displayed as configuration, not assumed Internet connectivity. Physical NICs
and bridge networking have not been validated by these QEMU tests.

## Sound

The x86-64 launcher attaches Intel HDA with a duplex codec. The driver routes
the codec to an output stream and uses DMA for actual stereo PCM. The bounded
WAV decoder accepts mono/stereo 8/16-bit PCM at 8–96 kHz and resamples to
48 kHz stereo PCM16. HDA recording and a complete Windows audio service stack
are not implemented; AC97 and physical sound hardware are unverified.

The Sounds page exposes 15 installed Windows events and their real WAVs.
Startup, logon, logoff, shutdown, Explorer navigation and successful emptying
of the Recycle Bin have event hooks. Other listed events can be previewed;
their presence in the list does not imply every device, print or UAC event is
wired to its producer yet.

The startup toggle is a machine setting, saved as
`C:\Windows\System32\config\startup-sound.bin`. Output volume, mute and scheme
are saved per user in
`C:\Users\<name>\AppData\Roaming\Microsoft\Windows\Themes\NT61.soundcfg`.
These are private versioned configuration files, not Windows AppEvents
registry compatibility. The taskbar and Sound properties use the same
persisted output settings, which are reloaded at sign-in and user switching.
Writes must flush successfully before the setting is applied. Per-application
mixing is not implemented.

For host output use the default `QEMU_AUDIO_BACKEND=sdl`. For a headless run
use `QEMU_AUDIO_BACKEND=none`. For a recording use
`QEMU_AUDIO_BACKEND=wav QEMU_AUDIO_OPTIONS=,path=/absolute/path/output.wav`.

## Reproducible validation

Run against a freshly packaged image directory. The boot harness makes a
disposable disk copy, including when persistence checks disable QEMU's
snapshot overlay. Fixture passwords are public test data.

```sh
TMPDIR=/dev/shm CARGO_TARGET_DIR=/dev/shm/nt61-host-validation cargo test -p nt61-desktop --lib
TMPDIR=/dev/shm python3 scripts/test-desktop-accounts.py --kvm --persist-reboot \
  --images-dir /path/to/images --output /path/to/account-results
TMPDIR=/dev/shm python3 scripts/test-desktop-network.py --kvm --audio \
  --images-dir /path/to/images --output /path/to/network-results
TMPDIR=/dev/shm python3 scripts/test-desktop-network.py --kvm --nic rtl8139 \
  --images-dir /path/to/images --output /path/to/rtl8139-results
TMPDIR=/dev/shm python3 scripts/test-desktop-network.py --kvm --nic e1000 \
  --images-dir /path/to/images --output /path/to/e1000-results
TMPDIR=/dev/shm python3 scripts/test-desktop-audio.py --kvm --persist-reboot --shutdown \
  --images-dir /path/to/images --output /path/to/audio-results
```

Network assertions inspect captured DHCP, ICMP, DNS and TCP frames, rather
than trusting status labels. Audio assertions inspect nonzero captured
hardware PCM, settings readback, taskbar integration and optional machine
reset/shutdown. These tests do not certify unrestricted Internet access,
physical hardware, pixel identity or full Windows 7 feature compatibility.
