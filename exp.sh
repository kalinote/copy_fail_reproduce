#!/bin/sh
set -e

# 需要安装nasm和ld
nasm -f elf64 ./payload.asm -o ./payload.o
ld -nostdlib -static -s --build-id=none -e _start -o ./payload.elf ./payload.o
rm -f ./payload.o
python3 ./copyfail.py
su