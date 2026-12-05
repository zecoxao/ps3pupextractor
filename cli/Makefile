# Native PS3 PUP container-splitter (CLI). Builds on Linux/macOS with cc,
# and on Windows with mingw (x86_64-w64-mingw32-gcc).
CC      ?= cc
CFLAGS  ?= -O2 -w
TARGET  ?= ps3pupextractor

$(TARGET): ps3pupextractor.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET) $(TARGET).exe
