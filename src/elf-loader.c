// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>
void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);
	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */
	Elf64_Ehdr *hdr = (Elf64_Ehdr *)elf_contents;

	if (memcmp(hdr->e_ident, ELFMAG, 4) != 0) { // primii 4 biti magic bytes
		fprintf(stderr, "Not a valid ELF file");
		exit(3);
	}
	if (hdr->e_ident[EI_CLASS] != ELFCLASS64) {
		fprintf(stderr, "Not a 64-bit ELF");
		exit(4);
	}

	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */
	// e_phoff distanta fata de inceputul fisierului (offset)
	Elf64_Phdr *tabel_segmente = (Elf64_Phdr *)(elf_contents + hdr->e_phoff);
	int i;
	void *adresa_tabel_segmente = NULL;
	// e_phnum cate segmente sunt in tabel
	for (i = 0; i < hdr->e_phnum; i++) {
		Elf64_Phdr *segment_crt = &tabel_segmente[i];

		if (segment_crt->p_type == PT_PHDR)
			adresa_tabel_segmente = (void *)segment_crt->p_vaddr;
		if (segment_crt->p_type == PT_LOAD) {
			// eliminam surplusul si obtinem un multiplu de 4096
			void *start_pagina_aliniata = (void *)(segment_crt->p_vaddr - segment_crt->p_vaddr % 4096);
			// marimea segmentului + acel surplus si obtinem marimea totala
			unsigned long dimensiune_totala_de_alocat = segment_crt->p_memsz + (segment_crt->p_vaddr % 4096);
			void *alocare_mem_segment = mmap(start_pagina_aliniata, dimensiune_totala_de_alocat,
											 PROT_READ | PROT_WRITE | PROT_EXEC,
											 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
			// copiez continutul din fisier in memoria alocata
			memcpy((void *)segment_crt->p_vaddr, elf_contents + segment_crt->p_offset, segment_crt->p_filesz);

			/**
			 * TODO: Load Memory Regions with Correct Permissions
			 * For each PT_LOAD segment:
			 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
			 *	- Use mprotect() or map with the correct permissions directly using mmap().
			 */
			int protectii = 0;

			if (segment_crt->p_flags & PF_R)
				protectii = protectii + PROT_READ;
			if (segment_crt->p_flags & PF_W)
				protectii = protectii + PROT_WRITE;
			if (segment_crt->p_flags & PF_X)
				protectii = protectii + PROT_EXEC;
			mprotect(start_pagina_aliniata, dimensiune_totala_de_alocat, protectii);
		}
	}

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */
	void *memorie_stiva = mmap(NULL, (8 * 1024 * 1024), PROT_READ | PROT_WRITE,
							   MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
	void *sp = memorie_stiva + (8 * 1024 * 1024);
	char *new_argv[argc + 1];
	int nr_var_mediu = 0;

	for (i = 0; envp[i] != NULL; i++)
		nr_var_mediu++;
	char *new_envp[nr_var_mediu + 1];

	for (i = 0; i < nr_var_mediu; i++) {
		long lungime = strlen(envp[i]) + 1;

		sp = sp - lungime;
		memcpy(sp, envp[i], lungime);
		new_envp[i] = sp;
	}
	new_envp[nr_var_mediu] = NULL;
	for (i = 0; i < argc; i++) {
		long lungime = strlen(argv[i]) + 1;

		sp = sp - lungime;
		memcpy(sp, argv[i], lungime);
		new_argv[i] = sp;
	}
	new_argv[argc] = NULL;
	unsigned long *sp_aliniat = (sp - ((unsigned long)sp % 16));

	sp_aliniat--;
	*sp_aliniat = 0;
	sp_aliniat--;
	*sp_aliniat = AT_NULL;
	sp_aliniat = sp_aliniat - 2;
	unsigned long *adresa = sp_aliniat;

	adresa[0] = rand();
	adresa[1] = rand();
	sp_aliniat--;
	*sp_aliniat = (unsigned long)adresa;
	sp_aliniat--;
	*sp_aliniat = AT_RANDOM;
	sp_aliniat--;
	*sp_aliniat = (unsigned long)adresa_tabel_segmente;
	*(--sp_aliniat) = AT_PHDR;
	*(--sp_aliniat) = hdr->e_phentsize;
	*(--sp_aliniat) = AT_PHENT;
	*(--sp_aliniat) = hdr->e_phnum;
	*(--sp_aliniat) = AT_PHNUM;
	*(--sp_aliniat) = 4096;
	*(--sp_aliniat) = AT_PAGESZ;
	*(--sp_aliniat) = 0;
	for (i = nr_var_mediu - 1; i >= 0; i--)
		*(--sp_aliniat) = (unsigned long)new_envp[i];
	*(--sp_aliniat) = 0;
	for (i = argc - 1; i >= 0; i--)
		*(--sp_aliniat) = (unsigned long)new_argv[i];
	*(--sp_aliniat) = (unsigned long)argc;
	sp = sp_aliniat;
	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */
	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void (*)())hdr->e_entry;

	// Transfer control
	__asm__ __volatile__(
		"mov %0, %%rsp\n"
		"xor %%rbp, %%rbp\n"
		"jmp *%1\n"
		:
		: "r"(sp), "r"(entry)
		: "memory");
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
