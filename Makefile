# Makefile для Windows/MinGW
# Собирает udp_win_bench.exe и запускает его

SRC = src/icmp_smurf/smurf.cpp
OUT = smurf.exe

CC = g++
CFLAGS = -O3 -std=c++17
LDFLAGS = -lws2_32

.PHONY: all build run clean

all: build

build:
	$(CC) $(CFLAGS) $(SRC) -o $(OUT) $(LDFLAGS)

run: build
	./$(OUT) 

clean:
	del /Q $(OUT)

start:
	uv run src/icmp_smurf/main.py
