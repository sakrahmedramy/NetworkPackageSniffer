.PHONY: all test test-live clean

all:
	mkdir -p build
	gcc -Wall -O2 sniffer.c -o build/sniffer

# No root needed
test:
	mkdir -p build
	gcc -Wall tests/test_sniffer.c -o build/test_sniffer
	./build/test_sniffer
	python3 tests/test_analyzer.py

# Captures real packets: sudo make test-live
test-live: all
	python3 tests/test_live_capture.py

clean:
	rm -rf build
