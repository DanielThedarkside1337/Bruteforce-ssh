# sshprank — Makefile
#
# Linux / Codespaces:
#   sudo apt-get install -y gcc libssh2-1-dev libssl-dev masscan
#   make            # -> ./sshprank
#   make check      # smoke test
#   make clean
#
# Windows (MSYS2 mingw64 + WinLibs gcc, host ini):
#   make win        # -> sshprank.exe  (libwinpthread statis, libssh2 tetap DLL)
#   make win-check
#   make win-clean
#
# Python original (sshprank.py) tidak di-build di sini:
#   pip/uv: paramiko python-masscan shodan

CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra
TARGET  := sshprank
SRC     := sshprank.c

# ---- Linux ----
LDLIBS  := -lssh2 -lssl -lcrypto -lpthread

# ---- Windows (MinGW-w64) ----
# Headers/libs libssh2+OpenSSL dari MSYS2 mingw64; winpthread harus statis
# (DLL-nya tidak ada di MSYS2 mingw64 dan yang dari WinLibs bentrok heap
# dengan libssh2-1.dll). Path libwinpthread.a sengaja eksplisit.
WIN_CC      ?= gcc
WIN_CFLAGS  ?= -O2 -Wall -Wextra
WIN_CPPFLAGS := -IC:/msys64/mingw64/include
WIN_LDFLAGS  := -LC:/msys64/mingw64/lib
WIN_LDLIBS   := -lssh2 -lssl -lcrypto -lws2_32 -ladvapi32
WINPTHREAD_A := C:/Users/user/AppData/Local/Microsoft/WinGet/Packages/BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe/mingw64/x86_64-w64-mingw32/lib/libwinpthread.a
WIN_TARGET   := sshprank.exe

.PHONY: all clean check win win-check win-clean help

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

check: $(TARGET)
	./$(TARGET) -V
	./$(TARGET) -H > /dev/null
	@echo "check OK"

clean:
	rm -f $(TARGET)

# ---- Windows ----
win: $(WIN_TARGET)

$(WIN_TARGET): $(SRC)
	$(WIN_CC) $(WIN_CFLAGS) -o $@ $< $(WIN_CPPFLAGS) $(WIN_LDFLAGS) $(WIN_LDLIBS) "$(WINPTHREAD_A)"

win-check: $(WIN_TARGET)
	./$(WIN_TARGET) -V
	./$(WIN_TARGET) -H > /dev/null
	@echo "win-check OK"

win-clean:
	rm -f $(WIN_TARGET)

help:
	@echo "Targets: all (Linux ./sshprank) | check | clean"
	@echo "         win (Windows sshprank.exe) | win-check | win-clean"
