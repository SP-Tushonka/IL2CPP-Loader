; Export stubs for the version.dll proxy. Each jumps through a slot of g_forward, which
; proxy.cpp fills from the system version.dll at attach. Order matches kForwardNames.
EXTERN g_forward:QWORD

.CODE

GetFileVersionInfoA PROC
    jmp QWORD PTR [g_forward + 0*8]
GetFileVersionInfoA ENDP

GetFileVersionInfoByHandle PROC
    jmp QWORD PTR [g_forward + 1*8]
GetFileVersionInfoByHandle ENDP

GetFileVersionInfoExA PROC
    jmp QWORD PTR [g_forward + 2*8]
GetFileVersionInfoExA ENDP

GetFileVersionInfoExW PROC
    jmp QWORD PTR [g_forward + 3*8]
GetFileVersionInfoExW ENDP

GetFileVersionInfoSizeA PROC
    jmp QWORD PTR [g_forward + 4*8]
GetFileVersionInfoSizeA ENDP

GetFileVersionInfoSizeExA PROC
    jmp QWORD PTR [g_forward + 5*8]
GetFileVersionInfoSizeExA ENDP

GetFileVersionInfoSizeExW PROC
    jmp QWORD PTR [g_forward + 6*8]
GetFileVersionInfoSizeExW ENDP

GetFileVersionInfoSizeW PROC
    jmp QWORD PTR [g_forward + 7*8]
GetFileVersionInfoSizeW ENDP

GetFileVersionInfoW PROC
    jmp QWORD PTR [g_forward + 8*8]
GetFileVersionInfoW ENDP

VerFindFileA PROC
    jmp QWORD PTR [g_forward + 9*8]
VerFindFileA ENDP

VerFindFileW PROC
    jmp QWORD PTR [g_forward + 10*8]
VerFindFileW ENDP

VerInstallFileA PROC
    jmp QWORD PTR [g_forward + 11*8]
VerInstallFileA ENDP

VerInstallFileW PROC
    jmp QWORD PTR [g_forward + 12*8]
VerInstallFileW ENDP

VerLanguageNameA PROC
    jmp QWORD PTR [g_forward + 13*8]
VerLanguageNameA ENDP

VerLanguageNameW PROC
    jmp QWORD PTR [g_forward + 14*8]
VerLanguageNameW ENDP

VerQueryValueA PROC
    jmp QWORD PTR [g_forward + 15*8]
VerQueryValueA ENDP

VerQueryValueW PROC
    jmp QWORD PTR [g_forward + 16*8]
VerQueryValueW ENDP

END
