; file cannot have same name as sys.c
; assembler assembles them both into sys.obj and linker ignores one
; need to convert: FreeLibrary - VirtualFree
.data

extern NtOpenProcessSSN:DWORD
extern NtOpenProcessAddr:QWORD

extern NtAllocateVirtualMemorySSN:DWORD
extern NtAllocateVirtualMemoryAddr:QWORD

extern NtWriteVirtualMemorySSN:DWORD
extern NtWriteVirtualMemoryAddr:QWORD

extern NtCreateThreadExSSN:DWORD
extern NtCreateThreadExAddr:QWORD

extern NtWaitForSingleObjectSSN:DWORD
extern NtWaitForSingleObjectAddr:QWORD

extern NtProtectVirtualMemorySSN:DWORD
extern NtProtectVirtualMemoryAddr:QWORD

extern NtQuerySystemInformationSSN:DWORD
extern NtQuerySystemInformationAddr:QWORD

extern NtCloseSSN:DWORD
extern NtCloseAddr:QWORD
.code

NtOpenProcess proc
  mov r10, rcx
  mov eax, NtOpenProcessSSN
  jmp QWORD PTR [NtOpenProcessAddr]
  ret
NtOpenProcess endp

NtAllocateVirtualMemory proc
  mov r10, rcx
  mov eax, NtAllocateVirtualMemorySSN
  jmp QWORD PTR [NtAllocateVirtualMemory]
  ret
NtAllocateVirtualMemory endp

NtWriteVirtualMemory proc
  mov r10, rcx
  mov eax, NtWriteVirtualMemorySSN
  jmp QWORD PTR [NtWriteVirtualMemoryAddr]
  ret
NtWriteVirtualMemory endp

NtCreateThreadEx proc
  mov r10, rcx
  mov eax, NtCreateThreadExSSN
  jmp QWORD PTR [NtCreateThreadExAddr]
  ret
NtCreateThreadEx endp

NtWaitForSingleObject proc
  mov r10, rcx
  mov eax, NtWaitForSingleObjectSSN
  jmp QWORD PTR [NtWaitForSingleObjectAddr]
  ret
NtWaitForSingleObject endp

NtProtectVirtualMemory proc
  mov r10, rcx
  mov eax, NtProtectVirtualMemorySSN
  jmp QWORD PTR [NtProtectVirtualMemoryAddr]
  ret
NtProtectVirtualMemory endp

NtQuerySystemInformation proc
  mov r10, rcx
  mov eax, NtQuerySystemInformationSSN
  jmp QWORD PTR [NtQuerySystemInformationAddr]
  ret
NtQuerySystemInformation endp

NtClose proc
	mov r10, rcx
	mov eax, NtCloseSSN
	jmp QWORD PTR [NtCloseAddr]
	ret
NtClose endp

end 