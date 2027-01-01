PS5_HOST ?= ps5
PS5_PORT ?= 9021

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

# Converted module (make it with: python3 tools/sprx2so.py IN.sprx dist/r6smenu.so)
SO      ?= ../dist/r6smenu.so
ELF     := ../dist/r6smenu.elf
SO_ABS  := $(abspath $(SO))
SO_SIZE := $(strip $(shell wc -c < $(SO_ABS)))

CFLAGS := -Wall -Werror -g -rdynamic \
          -DR6S_SO_SIZE=$(SO_SIZE) -DR6S_SO_FILE='"$(SO_ABS)"' $(EXTRA_CFLAGS)

all: $(ELF)

$(ELF): main.c $(SO_ABS)
	$(CC) $(CFLAGS) -o $@ main.c

clean:
	rm -f $(ELF)

test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $^
