#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* Signatures are hints, not proof that a file is valid. */
typedef struct { const unsigned char *bytes; size_t length; const char *name; const char *next; } Signature;
static const unsigned char png[]={0x89,'P','N','G',13,10,26,10}, jpg[]={0xff,0xd8,0xff}, zip[]={'P','K',3,4}, zip_empty[]={'P','K',5,6}, zip_span[]={'P','K',7,8}, pdf[]={'%','P','D','F','-'}, gif87[]={'G','I','F','8','7','a'}, gif89[]={'G','I','F','8','9','a'}, gz[]={0x1f,0x8b,0x08}, rar4[]={'R','a','r','!',0x1a,7,0}, rar5[]={'R','a','r','!',0x1a,7,1,0}, elf[]={0x7f,'E','L','F'}, pe[]={'M','Z'}, wav[]={'R','I','F','F'};
static const unsigned char sevenzip[]={0x37,0x7a,0xbc,0xaf,0x27,0x1c};
static const unsigned char xz[]={0xfd,0x37,0x7a,0x58,0x5a,0x00};
static const unsigned char sqlite[]={'S','Q','L','i','t','e',' ','f','o','r','m','a','t',' ','3',0};
static const unsigned char ogg[]={'O','g','g','S',0};
static const unsigned char flac[]={'f','L','a','C'};
static const unsigned char zstd[]={0x28,0xb5,0x2f,0xfd};
static const unsigned char bzip[]={'B','Z','h'};
static const unsigned char pcap_le[]={0xd4,0xc3,0xb2,0xa1}, pcap_be[]={0xa1,0xb2,0xc3,0xd4};
static const unsigned char pcap_ns_le[]={0x4d,0x3c,0xb2,0xa1}, pcap_ns_be[]={0xa1,0xb2,0x3c,0x4d};
static const unsigned char pcapng[]={0x0a,0x0d,0x0d,0x0a};
static const unsigned char pcapng_be[]={0x1a,0x2b,0x3c,0x4d}, pcapng_le[]={0x4d,0x3c,0x2b,0x1a};
static const Signature sigs[]={
 {pcapng,sizeof pcapng,"PCAPNG capture","Inspect packets with a trusted network analysis tool."},
 {pcap_le,sizeof pcap_le,"PCAP capture","Inspect packets with a trusted network analysis tool."},
 {pcap_be,sizeof pcap_be,"PCAP capture","Inspect packets with a trusted network analysis tool."},
 {pcap_ns_le,sizeof pcap_ns_le,"PCAP capture","Inspect packets with a trusted network analysis tool."},
 {pcap_ns_be,sizeof pcap_ns_be,"PCAP capture","Inspect packets with a trusted network analysis tool."},
 {bzip,sizeof bzip,"bzip2 stream","Inspect or decompress a copy with a trusted tool."},
 {zstd,sizeof zstd,"Zstandard stream","Inspect or decompress a copy with a trusted tool."},
 {flac,sizeof flac,"FLAC audio","Inspect audio metadata and spectrogram with a trusted tool."},
 {ogg,sizeof ogg,"Ogg container","Inspect audio or video streams and metadata with a trusted tool."},
 {sqlite,sizeof sqlite,"SQLite database","Inspect a copy with a trusted SQLite tool."},
 {xz,sizeof xz,"XZ stream","Inspect or decompress a copy with a trusted tool."},
 {sevenzip,sizeof sevenzip,"7z archive","List archive entries before extracting."},
 {png,sizeof png,"PNG image","Inspect the IHDR fields, metadata and any extra data after IEND."},
 {jpg,sizeof jpg,"JPEG image","Inspect EXIF metadata and check for data after the end marker."},
 {zip,sizeof zip,"ZIP archive","List entries before extracting. Multiple ZIP records can belong to one archive. Office documents may also use ZIP."},
 {zip_empty,sizeof zip_empty,"ZIP archive (empty signature)","List archive entries before extracting."},
 {zip_span,sizeof zip_span,"ZIP archive (spanned signature)","Inspect the archive structure before extracting."},
 {pdf,sizeof pdf,"PDF document","Inspect document metadata and embedded objects."},
 {gif87,sizeof gif87,"GIF image","Inspect frames, metadata and data after the trailer."},
 {gif89,sizeof gif89,"GIF image","Inspect frames, metadata and data after the trailer."},
 {gz,sizeof gz,"gzip stream","Inspect or decompress a copy with a trusted tool."},
 {rar5,sizeof rar5,"RAR archive","List entries before extracting."},
 {rar4,sizeof rar4,"RAR archive","List entries before extracting."},
 {elf,sizeof elf,"ELF executable","Inspect headers and strings without executing it."},
 {pe,sizeof pe,"Possible DOS/PE executable","Inspect headers without executing the file; MZ alone does not confirm PE."},
 {wav,sizeof wav,"RIFF container","Inspect the container subtype at offset 8 (e.g. WAVE or WEBP)."}
};
static unsigned long read_be32(const unsigned char *data) {
 return ((unsigned long)data[0]<<24) | ((unsigned long)data[1]<<16) |
        ((unsigned long)data[2]<<8) | (unsigned long)data[3];
}

static unsigned long read_le32(const unsigned char *data) {
 return (unsigned long)data[0] | ((unsigned long)data[1]<<8) |
        ((unsigned long)data[2]<<16) | ((unsigned long)data[3]<<24);
}

static unsigned int read_le16(const unsigned char *data) {
 return (unsigned int)data[0] | ((unsigned int)data[1]<<8);
}

static void print_sqlite_pages(const unsigned char *head, size_t available, unsigned long long size) {
 unsigned long page_size;
 unsigned long long pages, remainder, offset, missing;
 /* Only the first 18 bytes are needed, but a database header occupies 100 bytes. */
 if(size < 100 || available < 18) {
  puts("SQLite page size: unavailable (incomplete header)");
  return;
 }
 /* The big-endian field at offset 16 encodes a 65536-byte page as 1. */
 page_size = ((unsigned long)head[16] << 8) | head[17];
 if(page_size == 1) page_size = 65536UL;
 else if(page_size < 512 || page_size > 32768 || (page_size & (page_size - 1))) {
  puts("SQLite page size: unavailable (invalid page size)");
  return;
 }
 printf("SQLite page size (declared): %lu bytes\n", page_size);
 pages = size / page_size;
 remainder = size % page_size;
 if(!remainder) {
  printf("SQLite page alignment: exact (%llu page%s)\n", pages, pages == 1 ? "" : "s");
  return;
 }
 missing = page_size - remainder;
 if(!pages) {
  printf("SQLite page alignment: %llu byte%s short of the first page\n", missing, missing == 1 ? "" : "s");
  return;
 }
 offset = size - remainder;
 printf("SQLite page alignment: %llu byte%s from offset %llu (0x%llX) to EOF\n",
        remainder, remainder == 1 ? "" : "s", offset, offset);
 printf("  %llu byte%s short of the next page boundary. Check for truncation or appended data.\n",
        missing, missing == 1 ? "" : "s");
}

static void print_gif_screen(const unsigned char *head, size_t available, unsigned long long size) {
 /* The six-byte signature is followed by the seven-byte logical screen descriptor. */
 enum { GIF_SCREEN_END = 13 };
 unsigned int width, height, entries, bytes;
 if(available < GIF_SCREEN_END) {
  puts("GIF logical screen: unavailable (incomplete descriptor)");
  return;
 }
 width = read_le16(head+6);
 height = read_le16(head+8);
 if(!width || !height)
  puts("GIF logical screen: unavailable (zero width or height)");
 else
  printf("GIF logical screen (declared): %u x %u pixels\n", width, height);

 /* Bit 7 enables the global table. The low three bits encode its size. */
 if(!(head[10] & 0x80)) {
  puts("GIF global color table: none declared");
  return;
 }
 entries = 1U << ((head[10] & 7) + 1);
 bytes = 3 * entries;
 printf("GIF global color table: %u entries declared (%u bytes)", entries, bytes);
 if(size < GIF_SCREEN_END + bytes) {
  unsigned long long missing = GIF_SCREEN_END + bytes - size;
  printf(", %llu byte%s short", missing, missing == 1 ? "" : "s");
 }
 putchar('\n');
}

static void print_riff_size(const unsigned char *head, size_t available, unsigned long long size) {
 unsigned long length;
 unsigned long long end, difference;
 if(available < 12) {
  puts("RIFF size: unavailable (incomplete header)");
  return;
 }
 length = read_le32(head+4);
 if(length < 4) {
  puts("RIFF size: unavailable (size field below 4)");
  return;
 }
 if(length == 0xffffffffUL) {
  puts("RIFF size: unavailable (0xFFFFFFFF may be a placeholder)");
  return;
 }
 /* The first chunk's length includes the form type but excludes the first 8 bytes. */
 end = length + 8ULL;
 if(size == end) {
  printf("RIFF size: match (%llu bytes including header)\n", end);
  return;
 }
 difference = size > end ? size-end : end-size;
 printf("RIFF size: %llu byte%s %s declared end at offset %llu (0x%llX)\n",
        difference, difference == 1 ? "" : "s", size > end ? "after" : "short of", end, end);
 if(size > end && (length & 1UL))
  puts("  The first byte after the declared end may be alignment padding.");
 if(size > end && !memcmp(head+8,"AVI ",4))
  puts("  An AVI file can continue with another RIFF chunk.");
}

enum { WAVE_FMT_BYTES = 16 };
typedef struct {
 unsigned long long riff_end, check_at, fmt_end;
 unsigned char fmt[WAVE_FMT_BYTES];
} WaveScan;

/* The window ends at a chunk header or at the first 16 bytes of the fmt payload. */
static void scan_wave_chunk(WaveScan *scan, const unsigned char *window_end) {
 const unsigned char *header = window_end - 8;
 unsigned long long start = scan->check_at, end;
 unsigned long length;
 scan->check_at = 0;
 if(scan->fmt_end) {
  memcpy(scan->fmt, window_end - WAVE_FMT_BYTES, WAVE_FMT_BYTES);
  return;
 }
 length = read_le32(header+4);
 end = start + length;
 if(end > scan->riff_end) return;
 if(!memcmp(header,"fmt ",4)) {
  if(length < WAVE_FMT_BYTES) return;
  scan->fmt_end = end;
  scan->check_at = start + WAVE_FMT_BYTES;
 } else {
  /* The length excludes the pad byte after an odd-sized payload. */
  end += length & 1UL;
  if(end + 8 <= scan->riff_end) scan->check_at = end + 8;
 }
}

static void print_wave_format(const WaveScan *scan, unsigned long long size) {
 unsigned int tag, channels, bits;
 unsigned long rate;
 if(!scan->fmt_end || scan->fmt_end > size) {
  puts("WAVE format: unavailable (fmt chunk not confirmed)");
  return;
 }
 tag = read_le16(scan->fmt);
 if(tag != 1) {
  printf("WAVE format (declared): tag 0x%04X (only PCM tag 0x0001 is decoded)\n", tag);
  return;
 }
 channels = read_le16(scan->fmt+2);
 rate = read_le32(scan->fmt+4);
 bits = read_le16(scan->fmt+14);
 if(!channels || !rate || !bits)
  puts("WAVE format: unavailable (zero channel count, sample rate or bit depth)");
 else
  printf("WAVE format (declared): PCM, %u channel%s, %lu Hz, %u bit%s/sample\n",
         channels, channels == 1 ? "" : "s", rate, bits, bits == 1 ? "" : "s");
}

/* PNG processes the low bit first. Only IHDR and IEND need a CRC here. */
static unsigned long png_crc32(const unsigned char *data, size_t length) {
 unsigned long crc = 0xffffffffUL;
 size_t i;
 int bit;
 for(i=0; i<length; i++) {
  crc ^= data[i];
  for(bit=0; bit<8; bit++) {
   unsigned long low_bit = crc & 1UL;
   crc >>= 1;
   if(low_bit) crc ^= 0xedb88320UL;
  }
 }
 return crc ^ 0xffffffffUL;
}

/* Keep the PNG signature and the full first chunk, including its CRC field. */
enum { HEADER_PREVIEW = 16, PNG_IHDR_LENGTH = 13, PNG_CHUNK_OVERHEAD = 12,
       PNG_HEADER_BYTES = 8 + PNG_CHUNK_OVERHEAD + PNG_IHDR_LENGTH };
static int has_png_ihdr(const unsigned char *head) {
 return read_be32(head+8) == PNG_IHDR_LENGTH && !memcmp(head+12,"IHDR",4);
}

typedef struct {
 unsigned long long check_at, end;
 int saw_idat;
} PngScan;

/* At 12 bytes into a chunk the rolling window holds its length and type,
   and the entire CRC for an empty chunk. Skip payloads by their lengths. */
static void scan_png_chunk(PngScan *scan, const unsigned char *chunk) {
 unsigned long length = read_be32(chunk);
 if(length > 0x7fffffffUL) {
  scan->check_at = 0;
  return;
 }
 if(!memcmp(chunk+4,"IEND",4)) {
  if(scan->saw_idat && length == 0 && read_be32(chunk+8) == png_crc32(chunk+4,4))
   scan->end = scan->check_at;
  scan->check_at = 0;
  return;
 }
 if(!memcmp(chunk+4,"IDAT",4)) scan->saw_idat = 1;
 scan->check_at += PNG_CHUNK_OVERHEAD + length;
}

static void print_png_trailer(unsigned long long end, unsigned long long size) {
 if(!end) puts("PNG data after IEND: unavailable (IEND not confirmed)");
 else if(end == size) puts("PNG data after IEND: none");
 else printf("PNG data after IEND: %llu byte%s at offset %llu (0x%llX)\n",
             size-end, size-end == 1 ? "" : "s", end, end);
}

/* PNG IHDR bit depth counts bits per channel or, for type 3, per palette index. */
static void print_png_color(unsigned int type, unsigned int depth, int crc_ok) {
 const char *name;
 int packed = depth == 1 || depth == 2 || depth == 4;
 int valid = depth == 8 || depth == 16;
 switch(type) {
  case 0: name = "grayscale"; valid = valid || packed; break;
  case 2: name = "RGB"; break;
  case 3: name = "indexed"; valid = packed || depth == 8; break;
  case 4: name = "grayscale with alpha"; break;
  case 6: name = "RGB with alpha"; break;
  default:
   printf("PNG color: unavailable (unknown color type %u)\n", type);
   return;
 }
 if(!valid) {
  printf("PNG color: unavailable (invalid bit depth %u for color type %u)\n", depth, type);
  return;
 }
 printf("PNG color (declared in IHDR): %s (type %u), %u bit%s per %s\n",
        name, type, depth, depth == 1 ? "" : "s", type == 3 ? "palette index" : "channel");
 if(!crc_ok) return;
 if(type == 3)
  puts("  Inspect the PLTE palette and any tRNS transparency entries.");
 else if(type == 4 || type == 6)
  puts("  Inspect the alpha channel separately to see how opacity varies.");
}

static void print_png_header(const unsigned char *head, size_t available) {
 unsigned long width, height, stored, computed;
 if(available < PNG_HEADER_BYTES) {
  puts("PNG dimensions: unavailable (incomplete header)");
  puts("PNG IHDR CRC: not checked");
  return;
 }
 if(!has_png_ihdr(head)) {
  puts("PNG dimensions: unavailable (expected a 13-byte IHDR first)");
  puts("PNG IHDR CRC: not checked");
  return;
 }
 width = read_be32(head+16);
 height = read_be32(head+20);
 if(!width || !height || width > 0x7fffffffUL || height > 0x7fffffffUL)
  puts("PNG dimensions: unavailable (width or height out of range)");
 else
  printf("PNG dimensions (declared in IHDR): %lu x %lu pixels\n", width, height);

 /* Cover the chunk type and data, excluding the length and stored CRC. */
 computed = png_crc32(head+12, 4+PNG_IHDR_LENGTH);
 stored = read_be32(head+PNG_HEADER_BYTES-4);
 print_png_color(head[25], head[24], stored == computed);
 if(stored == computed)
  printf("PNG IHDR CRC: match (0x%08lX)\n", stored);
 else {
  printf("PNG IHDR CRC: mismatch (stored 0x%08lX, computed 0x%08lX)\n", stored, computed);
  puts("Warning: The declared PNG dimensions and color information may be unreliable.");
 }
}

static int pcapng_header_valid(const unsigned char *data) {
 unsigned long length;
 if(!memcmp(data+8,pcapng_le,4))
  length=read_le32(data+4);
 else if(!memcmp(data+8,pcapng_be,4))
  length=read_be32(data+4);
 else return 0;
 return length>=28 && (length%4)==0;
}
/* Only check offset zero. The UTF-32LE mark starts with the UTF-16LE mark. */
static const char *bom_encoding(const unsigned char *head, size_t available) {
 if(available>=4 && !memcmp(head,"\xff\xfe\x00\x00",4)) return "UTF-32LE";
 if(available>=4 && !memcmp(head,"\x00\x00\xfe\xff",4)) return "UTF-32BE";
 if(available>=3 && !memcmp(head,"\xef\xbb\xbf",3)) return "UTF-8";
 if(available>=2 && !memcmp(head,"\xff\xfe",2)) return "UTF-16LE";
 if(available>=2 && !memcmp(head,"\xfe\xff",2)) return "UTF-16BE";
 return NULL;
}

static size_t signature_length(const Signature *sig) {
 return sig->bytes==pcapng ? 12 : sig->bytes==gz ? 10 : sig->length + (sig->bytes==bzip ? 1 : 0);
}
static int signature_matches(const Signature *sig, const unsigned char *data, size_t available) {
 size_t needed=signature_length(sig);
 return available>=needed && !memcmp(data,sig->bytes,sig->length) &&
        (sig->bytes!=gz || !(data[sig->length] & 0xe0)) &&
        (sig->bytes!=pcapng || pcapng_header_valid(data)) &&
        (sig->bytes!=bzip || (data[sig->length]>='1' && data[sig->length]<='9'));
}

enum { SIGNATURE_COUNT = sizeof sigs/sizeof sigs[0], EMBEDDED_LIMIT = 10 };
typedef struct Candidate {
 const Signature *sig;
 const struct Candidate *next;
} Candidate;
typedef struct {
 Candidate nodes[SIGNATURE_COUNT];
 const Candidate *first[256];
 const Signature *found[EMBEDDED_LIMIT];
 unsigned long long offsets[EMBEDDED_LIMIT];
 size_t count;
 int more;
} EmbeddedScan;

/* Prepend in reverse so rules with the same first byte keep their table order. */
static void index_signatures(EmbeddedScan *scan) {
 size_t i;
 for(i=SIGNATURE_COUNT; i>0; i--) {
  Candidate *node = &scan->nodes[i-1];
  unsigned char key = sigs[i-1].bytes[0];
  node->sig = &sigs[i-1];
  node->next = scan->first[key];
  scan->first[key] = node;
 }
}

static void scan_embedded_start(EmbeddedScan *scan, const unsigned char *data,
                                size_t available, unsigned long long offset) {
 const Candidate *node;
 for(node=scan->first[data[0]]; node; node=node->next) {
  if(!signature_matches(node->sig,data,available)) continue;
  if(scan->count == EMBEDDED_LIMIT) {
   scan->more = 1;
   return;
  }
  scan->offsets[scan->count] = offset;
  scan->found[scan->count] = node->sig;
  scan->count++;
 }
}

/* At nonzero offsets, a ZIP record need not start a separate archive. */
static const char *embedded_name(const Signature *sig) {
 if(sig->bytes==zip) return "ZIP local file header";
 if(sig->bytes==zip_empty) return "ZIP end of central directory";
 if(sig->bytes==zip_span) return "ZIP data descriptor or spanning marker";
 return sig->name;
}
enum { STRING_MIN = 4, STRING_LIMIT = 10, STRING_PREVIEW = 80 };
enum { GZIP_FEXTRA = 0x04, GZIP_FNAME = 0x08 };
typedef struct {
 unsigned long long offset, length;
 unsigned char preview[STRING_PREVIEW];
 int terminated;
} GzipName;

static void print_gzip_name(const GzipName *name, unsigned long long size) {
 size_t i;
 if(!name->offset) {
  puts("gzip original name: not declared");
  return;
 }
 if(size < name->offset) {
  puts("gzip original name: unavailable (truncated extra field)");
  return;
 }
 if(!name->terminated) {
  puts("gzip original name: unavailable (missing NUL terminator)");
  return;
 }
 printf("gzip original name at offset %llu (0x%llX): \"", name->offset, name->offset);
 /* Escape control bytes and delimiters so the untrusted name stays on one line. */
 for(i=0; i<name->length && i<sizeof name->preview; i++) {
  unsigned char c = name->preview[i];
  if(c>=32 && c<=126 && c!='"' && c!='\\') putchar(c);
  else printf("\\x%02X", (unsigned int)c);
 }
 putchar('"');
 if(name->length > STRING_PREVIEW)
  printf(" ... [%llu bytes total, %llu omitted]", name->length, name->length - STRING_PREVIEW);
 putchar('\n');
}

typedef struct {
 unsigned long long offset, length, matches;
 char preview[STRING_PREVIEW + 1];
} StringScan;

/* A delimiter and EOF both finish the current run of printable bytes. */
static void finish_string(StringScan *scan) {
 unsigned long long length = scan->length;
 scan->length = 0;
 if(length < STRING_MIN) return;
 scan->matches++;
 if(scan->matches > STRING_LIMIT) return;

 scan->preview[length < STRING_PREVIEW ? length : STRING_PREVIEW] = '\0';
 printf("  [offset %llu (0x%llX)] %s", scan->offset, scan->offset, scan->preview);
 if(length > STRING_PREVIEW)
  printf("... [%llu bytes total, %llu omitted]", length, length - STRING_PREVIEW);
 putchar('\n');
}
static int output_ok(void) {
 if(fflush(stdout)==EOF || ferror(stdout)) {fputs("Error writing output.\n",stderr); return 0;}
 return 1;
}
static void usage(const char *exe) { printf("MISC-Compass 0.2.41\nUsage: %s [--] <file>\n       %s --help\n       %s --version\n",exe,exe,exe); }
int main(int argc,char **argv) {
 FILE *f; unsigned char buf[8192], head[PNG_HEADER_BYTES]; size_t n,i,hn=0;
 unsigned long long count=0, freq[256]={0}, printable=0;
 double entropy=0; const Signature *match=NULL;
 const char *encoding;
 StringScan strings={0};
 GzipName gzip_name={0};
 PngScan png_scan={0};
 WaveScan wave_scan={0};
 int is_wave=0;
 unsigned char window[16]={0}; size_t wn=0;
 EmbeddedScan embedded={0};
 if(argc==2 && !strcmp(argv[1],"--version")) { puts("MISC-Compass 0.2.41"); return output_ok()?0:1; }
 if(argc==2 && (!strcmp(argv[1],"--help") || !strcmp(argv[1],"-h"))) {usage(argv[0]); return output_ok()?0:1;}
 if((argc==2 && !strcmp(argv[1],"--")) || (argc!=2 && !(argc==3 && !strcmp(argv[1],"--")))) {usage(argv[0]); return 2;}
 f=fopen(argv[argc-1],"rb"); if(!f) {perror("Cannot open file"); return 1;}
 index_signatures(&embedded);
 puts("MISC-Compass 0.2.41 | offline, read-only analysis");
 printf("Printable ASCII strings (first %d, minimum %d characters; truncated at %d):\n",
        STRING_LIMIT, STRING_MIN, STRING_PREVIEW);
 while((n=fread(buf,1,sizeof buf,f))>0) for(i=0;i<n;i++) {
  unsigned char c=buf[i];
  /* Keep a rolling window so signatures crossing read boundaries are found. */
  if(wn<sizeof window) window[wn++]=c;
  else {memmove(window,window+1,sizeof window-1); window[sizeof window-1]=c;}
  if(hn<sizeof head) {
   head[hn++]=c;
   /* FNAME follows the fixed header and, if present, XLEN and its extra bytes. */
   if(hn==10 && !memcmp(head,gz,sizeof gz) && (head[3]&GZIP_FNAME))
    gzip_name.offset = (head[3]&GZIP_FEXTRA) ? 12 : 10;
   if(hn==12 && gzip_name.offset && (head[3]&GZIP_FEXTRA))
    gzip_name.offset += read_le16(head+10);
   if(hn==12 && !memcmp(head,wav,4) && !memcmp(head+8,"WAVE",4)) {
    unsigned long length = read_le32(head+4);
    is_wave = 1;
    if(length >= 12 && length != 0xffffffffUL) {
     wave_scan.riff_end = 8ULL + length;
     wave_scan.check_at = 12 + 8; /* RIFF/WAVE header plus the first subchunk header. */
    }
   }
   if(hn==PNG_HEADER_BYTES && !memcmp(head,png,sizeof png) && has_png_ihdr(head))
    png_scan.check_at = PNG_HEADER_BYTES + PNG_CHUNK_OVERHEAD;
  }
  if(gzip_name.offset && count>=gzip_name.offset && !gzip_name.terminated) {
   if(c==0) gzip_name.terminated = 1;
   else {
    if(gzip_name.length < STRING_PREVIEW) gzip_name.preview[gzip_name.length] = c;
    gzip_name.length++;
   }
  }
  freq[c]++; count++;
  /* A full window covers the longest rule. Check starts in order, skipping offset 0. */
  if(!embedded.more && wn==sizeof window && count>wn)
   scan_embedded_start(&embedded,window,wn,count-wn);
  if(count==png_scan.check_at && wn>=PNG_CHUNK_OVERHEAD)
   scan_png_chunk(&png_scan,window+wn-PNG_CHUNK_OVERHEAD);
  if(count==wave_scan.check_at && wn>=WAVE_FMT_BYTES)
   scan_wave_chunk(&wave_scan,window+wn);
  if(c>=32 && c<=126) {
   printable++;
   if(!strings.length) strings.offset=count-1;
   if(strings.length < STRING_PREVIEW) strings.preview[strings.length]=(char)c;
   strings.length++;
  } else if(strings.length) {
   finish_string(&strings);
  }
 }
 if(ferror(f)) {fputs("Error reading file.\n",stderr); fclose(f); return 1;}
 /* The first byte was checked above or is the file header for a short file. */
 for(i=1; i<wn && !embedded.more; i++)
  scan_embedded_start(&embedded,window+i,wn-i,count-wn+i);
 finish_string(&strings);
 if(!strings.matches) puts("  (none)");
 if(strings.matches > STRING_LIMIT) printf("  Additional strings omitted after the first %d.\n", STRING_LIMIT);
 printf("\nEmbedded signatures (first %d):\n",EMBEDDED_LIMIT);
 if(!embedded.count) puts("  (none)");
 for(i=0; i<embedded.count; i++)
  printf("  Embedded signature at offset %llu (0x%llX): %s\n",
         embedded.offsets[i],embedded.offsets[i],embedded_name(embedded.found[i]));
 if(embedded.more) printf("  Additional signatures omitted after the first %d.\n",EMBEDDED_LIMIT);
 fclose(f);
 for(i=0;i<SIGNATURE_COUNT;i++) if(signature_matches(&sigs[i],head,hn)) {match=&sigs[i]; break;}
 encoding=match ? NULL : bom_encoding(head,hn);
 for(i=0;i<256;i++) if(freq[i] && count) {double p=(double)freq[i]/(double)count; entropy-=p*log(p)/log(2.0);}
 printf("\nSize: %llu bytes\nHeader:",count);
 for(i=0;i<hn && i<HEADER_PREVIEW;i++) printf(" %02X",head[i]);
 if(!hn) printf(" (empty)");
 if(is_wave)
  puts("\nPossible type: RIFF/WAVE audio");
 else if(match && match->bytes==wav && hn>=12 && !memcmp(head+8,"WEBP",4))
  puts("\nPossible type: RIFF/WEBP image");
 else if(match && match->bytes==wav && hn>=12 && !memcmp(head+8,"AVI ",4))
  puts("\nPossible type: RIFF/AVI video");
 else if(encoding) printf("\nPossible type: text (BOM suggests %s)\n",encoding);
 else printf("\nPossible type: %s\n",match?match->name:"unknown");
 if(match && match->bytes==gz) print_gzip_name(&gzip_name,count);
 if(match && match->bytes==sqlite) print_sqlite_pages(head,hn,count);
 if(match && (match->bytes==gif87 || match->bytes==gif89)) print_gif_screen(head,hn,count);
 if(match && match->bytes==wav) print_riff_size(head,hn,count);
 if(is_wave) print_wave_format(&wave_scan,count);
 if(match && match->bytes==png) {
  print_png_header(head,hn);
  print_png_trailer(png_scan.end,count);
 }
 if(count) printf("ASCII printable bytes: %.1f%%\nEntropy: %.3f bits/byte\n",100.0*(double)printable/(double)count,entropy);
 else puts("ASCII printable bytes: unavailable (empty file)\nEntropy: unavailable (empty file)");
 printf("Embedded signatures are byte-pattern clues only; matches may be coincidental and are capped at %d.\n",EMBEDDED_LIMIT);
 puts("\nWhy: file signatures compare bytes at offset 0; extensions can be misleading. A match does not validate the file.");
 puts("Entropy measures byte diversity, not encryption: compressed and random-looking data can also score high. Small files can be misleading.");
 if(is_wave)
  puts("Next: Inspect audio metadata and waveform or spectrogram.");
 else if(match && match->bytes==wav && hn>=12 && !memcmp(head+8,"WEBP",4))
  puts("Next: Inspect image metadata and animation frames.");
 else if(match && match->bytes==wav && hn>=12 && !memcmp(head+8,"AVI ",4))
  puts("Next: Inspect video metadata and streams.");
 else if(encoding)
  printf("Next: Try opening a copy as %s in a text editor. The byte order mark (BOM) is only a hint.\n",encoding);
 else printf("Next: %s\n",match?match->next:"Check the hex header, filename and strings; an unknown signature does not imply malicious content.");
 puts("Treat extracted strings as untrusted clues. Avoid running unknown files.");
 return output_ok()?0:1;
}
