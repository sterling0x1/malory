# Dolphin lab (GameCube / Wii)

Flathub's Dolphin (the build EmuDeck installs), run outside flatpak with its own KDE runtime under Xvfb:

```sh
flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
flatpak install --user -y flathub org.DolphinEmu.dolphin-emu
F=$HOME/.local/share/flatpak; A=$F/app/org.DolphinEmu.dolphin-emu/current/active/files
R=$F/runtime/org.kde.Platform/x86_64/6.11/active/files
xvfb-run -a env QT_QPA_PLATFORM=xcb QT_PLUGIN_PATH=$R/lib/plugins:$A/lib/plugins \
  $R/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 \
  --library-path $A/lib:$R/lib/x86_64-linux-gnu:$R/lib/x86_64-linux-gnu/pulseaudio:$R/lib \
  $A/bin/dolphin-emu -b -v Null -u $PWD/user -e MLRY01.iso
```

`python3 mkdol.py lab.dol` builds a homebrew .dol (code at 0x80003100, no disc ID);
`python3 -c "import mkdol; mkdol.make_iso('MLRY01.iso')"` builds a tiny GameCube disc (ID MLRY01, code at
0x80004000, loaded by a hand-written apploader). Counters at 0x80400000: +0 word (stw in `bump`), +0x10 half,
+0x12 byte, +4 loop word, +0x20 float, +0x28 double, +0x40/+0x44/+0x48 three `stw …, 0(r5)` in one block.

Lab results (2609b): Find exact / unknown → increased lands on the counters; Watch names every store exactly
(including the three offset-0 stores, told apart by host store order); live NOP freezes the counter and Undo
restores it (0.3–1.2 s); a saved patch is applied by Dolphin itself at the next boot.
