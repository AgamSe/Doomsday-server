CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -pthread
LDFLAGS = -lcrypto -pthread

SRCS    = server.c config.c crypto_utils.c challenge.c auth.c storage.c
TARGET  = lab_server

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

clean:
	rm -f $(TARGET)