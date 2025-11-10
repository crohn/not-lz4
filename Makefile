test: lz4.o test_lz4
	@./test

lz4.o: lz4.c
	gcc -I. -c lz4.c -Wall

test_lz4: lz4.o
	gcc -o test -I. test_lz4.c lz4.o -Wall

clean:
	rm -f test lz4.o

.PHONY: test clean
