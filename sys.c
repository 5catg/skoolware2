#include "sys.h"
#include "general.h"




//
// dynamically findsyscalls
//
BOOL FindSyscallInfo(HMODULE hNtdll, LPCSTR lpSyscallName, PDWORD pdwSSN, PQWORD pqwAddr) {

	UINT_PTR SysCallModule = (UINT_PTR)GetProcAddress(hNtdll, lpSyscallName);
	if (!SysCallModule) {
		*pdwSSN = 0;
		pqwAddr = 0;
		warn("Could not get syscall func %s: Error %ld", lpSyscallName, GetLastError());
		return FALSE;
	}
	
	BYTE SyscallOpcode[2] = { 0x0F, 0x05 };
	info("Getting syscall info %s", lpSyscallName);

	*pdwSSN = *(PBYTE)(SysCallModule + 4);
	*pqwAddr = SysCallModule + 0x12;
	if (memcmp(SyscallOpcode, *pqwAddr, sizeof(SyscallOpcode)) == 0){
		okay("got syscall info %s", lpSyscallName);
		return TRUE;
	}

	return FALSE;
	
	
	
}




//
//finds target process in windows based on name -- ntquerysysteminformation
//

BOOL FindProcW(PHANDLE phProcess, PDWORD PID, POBJECT_ATTRIBUTES OA, PCLIENT_ID CID, LPWSTR lpProcName, DWORD dwDesiredAccess) {

	NTSTATUS STATUS;
	SYSTEM_INFORMATION_CLASS SIC = SystemProcessInformation;
	PSYSTEM_PROCESS_INFORMATION sysProcInfo = NULL;
	PSIZE_T bufSize = 0;

	//gets required bufSize for buffer
	STATUS = NtQuerySystemInformation(SIC, 0, 0, &bufSize);
	if (!bufSize) {
		*PID = 0;
		*phProcess = NULL;
		warn("Failed to get buffsize: Error %08x", STATUS);
		return FALSE;
	}
	
	//allocate buffer
	STATUS = NtAllocateVirtualMemory(
		GetCurrentProcess(),
		(PVOID) & sysProcInfo,
		0,
		& bufSize,
		MEM_RESERVE | MEM_COMMIT,
		PAGE_READWRITE
	);
	if (STATUS != STATUS_SUCCESS) {
		*PID = 0;
		*phProcess = 0;
		warn("Failed to Allocate Virtual Memory: Error %08x", STATUS);
		return FALSE;
	}

	
	STATUS = NtQuerySystemInformation(SIC, sysProcInfo, bufSize, NULL);
	if (STATUS != STATUS_SUCCESS) {
		*PID = 0;
		*phProcess = NULL;
		VirtualFree(sysProcInfo, 0, MEM_RELEASE); //convert to syscall
		warn("Failed to query system information: Error %08x", STATUS);
		return FALSE;
	}

	while (1) { ////iterates through linked list sysProcInfo
		if (lstrcmpiW(lpProcName, sysProcInfo->ImageName.Buffer) == 0) {
			okay("Process found: %ls",sysProcInfo->ImageName.Buffer);
			// <warning C4311: 'type cast': pointer truncation from 'HANDLE' to 'DWORD'>
			*PID = (DWORD)sysProcInfo->UniqueProcessId; // figure out how to properly convert pspcidtable handle to pid conversion
			printf("PID: %d\n", *PID);
			//open process

			// <warning C4047: '=': 'HANDLE' differs in levels of indirection from 'DWORD'>
			CID->UniqueProcess = *PID; //see above where PID is defined

			STATUS = NtOpenProcess(phProcess, dwDesiredAccess, OA, CID);

			if (STATUS != STATUS_SUCCESS) {
				
				*phProcess = NULL;
				VirtualFree(sysProcInfo, 0, MEM_RELEASE); //convert to syscall
				warn("Failed to open process: Error %08x", STATUS);
				return FALSE;
			}

			VirtualFree(sysProcInfo, 0, MEM_RELEASE); //convert to syscall
			return TRUE;

		}
		if (!sysProcInfo->NextEntryOffset) {
			*PID = 0;
			*phProcess = NULL;
			VirtualFree(sysProcInfo, 0, MEM_RELEASE); //convert to syscall
			warn("Process doesn't exist");
			return FALSE;
		}
		sysProcInfo = (PSYSTEM_PROCESS_INFORMATION)((ULONG_PTR)sysProcInfo + sysProcInfo->NextEntryOffset);
	}

}