ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif
ELF := ../dist/r6s_dump.elf
CFLAGS := -Wall -Werror -g $(EXTRA_CFLAGS)
all: $(ELF)
$(ELF): main.c
	$(CC) $(CFLAGS) -o $@ main.c
clean:
	rm -f $(ELF)
