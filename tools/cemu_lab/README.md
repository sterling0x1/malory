# Cemu (Wii U) lab

Cemu runs here headless: AppImage extracted, Xvfb, Mesa llvmpipe Vulkan (`apt install libopengl0 mesa-vulkan-drivers`).

    python3 mkelf.py                       # lab.elf: Cemu loads plain big-endian ELFs as Homebrew Launcher ELFs
    mkdir -p home/.config/Cemu home/mlc    # settings.xml with <mlc_path> skips the first-run wizard
    HOME=$PWD/home xvfb-run -a ./squashfs-root/AppRun -g $PWD/lab.elf

lab.elf writes MALORY-LAB-TEST! at Wii U 0x00900000, loads r14..r20 with 0xA00n000n and counts at 0x00900100.
Checked with Cemu 2.2 and 2.6 (`Init Wii U memory space (base: …)` in log.txt; the map-only base agrees).
Note: Cemu's recompiler forwards the counter's store to its next load inside the tight loop, so external writes to
0x00900100 are overwritten at once; 0x00900104.. and 0x00900108 take writes and freezes normally.
