# MISC-Compass 🧭

面向 CTF MISC 初学者的离线文件分析与学习引导工具。它读取文件、展示线索并解释判断依据，帮助你决定下一步检查什么。当前为 **0.2.41 版本**，使用 C99 编写，无网络请求，不执行、解压或修改待分析文件。

## 能做什么

- 通过文件头识别 PNG、JPEG、ZIP、PDF、GIF、gzip、bzip2、XZ、Zstandard、RAR、7z、SQLite、PCAP、PCAPNG、Ogg、FLAC、ELF、MZ 和 RIFF 的常见签名，并区分 RIFF 中的 WAVE、WEBP 和 AVI。
- 根据文件开头的字节顺序标记（BOM）提示可尝试的编码，包括 UTF-8、UTF-16LE、UTF-16BE、UTF-32LE 和 UTF-32BE。
- 读取 PNG 声明的宽高、颜色类型和位深，核对 `IHDR` 校验值，并报告 `IEND` 后额外数据的长度和起始偏移。
- 读取 GIF87a 和 GIF89a 的画布尺寸及全局颜色表大小，文件过短时提示颜色表还缺多少字节。
- 比较文件开头的 RIFF 块声明长度与实际文件大小，报告相差的字节数和声明的结束位置。
- 读取 WAV 格式块中声明的 PCM 声道数、采样率和位深，方便核对音频编辑器的导入参数。
- 检查 SQLite 主数据库文件的长度是否为页大小的整数倍，标出末尾不足一页的数据位置和长度。
- 预览 gzip 文件头里声明的原文件名和起始偏移，包括不足 4 字节的短文件名。
- 在独立结果区列出非零偏移处的常见文件头和 ZIP 记录标记。按偏移显示最靠前的 10 个匹配，包括结束位置相同的重叠签名，超出时提示结果被省略。
- 输出文件大小、前 16 字节、ASCII 可打印字符比例和字节熵。
- 列出前 10 条连续至少 4 字节的可打印 ASCII 字符串，标注十进制和十六进制起始偏移。每条最多预览 80 字节，超过时显示总长度和省略字节数。若还有更多字符串，程序会另行提示。
- 根据线索提供下一步建议和判断原理，包括 RIFF 子类型的专门建议。界面目前使用英文，便于跨平台终端显示。

PCAPNG 识别检查字节序与块长度字段，但不验证整个数据块。gzip 识别要求至少 10 字节的固定头部，并检查压缩方法和保留标志位；签名只是提示：格式可能伪造或损坏，未知签名也不代表恶意。空文件没有可计算的比例或熵；熵不是加密检测器；字符串可能包含终端控制以外的误导内容，勿直接信任。不会提取嵌入文件、递归扫描或自动破解隐写。

### 为什么找不到 ASCII 字符串，文件里却可能有文字

假设 `Header` 显示 `FF FE 4D 00 49 00 53 00 43 00`。按 [Unicode 的 BOM 对照表](https://www.unicode.org/faq/utf_bom.html#bom4)，开头的 `FF FE` 提示 UTF-16 小端序。后面每个字母都跟着一个 `00`，所以 ASCII 扫描找不到连续 4 个可打印字节。看到 `BOM suggests UTF-16LE` 时，试着用文本编辑器按 UTF-16LE 打开副本，就能读到 `MISC`。

程序只在偏移 0 检查完整标记，优先匹配较长的标记。例如，`FF FE 00 00` 会提示 UTF-32LE，也可能是 UTF-16LE 的标记后跟一个空字符。程序不解码或验证正文，没有 BOM 时也可能是文本。

### 如何读懂 GIF 画布和颜色表

程序从文件开头的 13 字节读取 GIF 签名和逻辑屏幕描述符。按 [GIF 格式规范第 18、19 节](https://www.w3.org/Graphics/GIF/spec-gif89a.txt)，偏移 `0x06` 和 `0x08` 处分别是宽和高，各占 2 字节，低位在前。例如，`2C 01 02 00` 表示画布为 300 × 2 像素。单帧可能只占画布的一部分。

偏移 `0x0A` 处字节的最高位为 1 时，全局颜色表从 `0x0D` 开始。把最低 3 位的值记为 `n`，用 C 表达式 `1U << (n + 1)` 即可算出条目数。每个 RGB 条目占 3 字节。例如，`0x80` 表示 2 个条目，共需 6 字节。如果文件只剩 5 字节，程序会提示 `1 byte short`。

描述符不完整或宽高为零时，尺寸显示为 `unavailable`。颜色表显示 `none declared` 时，单帧仍可使用局部颜色表。程序只检查头部声明和可用字节数，不解码帧，也不验证颜色表内容。对文件内部的 GIF 签名只报告偏移。

### 如何核对 PNG 宽高和校验值

看到 `PNG dimensions (declared in IHDR): 300 x 2 pixels` 时，可以用十六进制编辑器核对。按照 [W3C PNG 规范](https://www.w3.org/TR/png-3/#11IHDR)，宽度从偏移 `0x10` 开始，高度从 `0x14` 开始，各占 4 字节，高位在前。这个例子中，两组字节分别为 `00 00 01 2C` 和 `00 00 00 02`。

程序只为文件开头的 PNG 读取尺寸并校验 `IHDR`，对嵌入的 PNG 只报告签名偏移。程序需要前 33 字节来确认首块为 `IHDR` 且数据区长 13 字节。宽高的有效范围是 1 到 2,147,483,647。读不到尺寸或数值越界时，程序会显示 `unavailable` 并说明原因。

程序按 [PNG 的 CRC 规则](https://www.w3.org/TR/png-3/#5CRC-algorithm) 对 `IHDR` 类型和数据共 17 字节计算 CRC-32，再与偏移 `0x1D` 处保存的 4 字节校验值比较。

- `match` 表示两个值一致。宽高是否越界、颜色类型与位深的组合是否有效仍需单独判断。
- `mismatch` 会列出文件保存的值和程序计算的值。尺寸和颜色信息可能不可靠，程序会跳过通道和调色板建议。
- `not checked` 表示头部不完整、首块类型有误或数据区长度不符。

### 如何判断 PNG 该看哪个通道

在十六进制编辑器中查看偏移 `0x18` 和 `0x19`，这两个字节依次表示位深和颜色类型。例如，`08 06` 会显示 `RGB with alpha (type 6), 8 bits per channel`。红、绿、蓝和 Alpha 四个通道各占 8 位。可以单独查看 Alpha 通道，观察不同区域的不透明度。

下表列出 [PNG 规范表 12](https://www.w3.org/TR/png-3/#11IHDR) 允许的组合。遇到未知颜色类型或不支持的位深组合，程序会显示 `unavailable` 和具体原因。

| 颜色类型 | 图像内容 | 允许的位深（位） | 计量对象 |
| --- | --- | --- | --- |
| 0 | 灰度 | 1、2、4、8、16 | 每个灰度值 |
| 2 | RGB | 8、16 | 每个通道 |
| 3 | 索引色 | 1、2、4、8 | 每个调色板索引 |
| 4 | 灰度和 Alpha | 8、16 | 每个通道 |
| 6 | RGB 和 Alpha | 8、16 | 每个通道 |

对于索引色图片，先看 `PLTE` 调色板，再检查是否有 [`tRNS` 透明度信息](https://www.w3.org/TR/png-3/#11tRNS)。灰度和 RGB 图片也可以通过 `tRNS` 指定透明色。程序只根据 `IHDR` 给出建议，不验证这两个数据块，也不解码像素。

### 如何定位 PNG 结束后的数据

例如，`PNG data after IEND: 4 bytes at offset 73 (0x49)` 表示图片结束后还有 4 字节。用十六进制编辑器跳到偏移 `0x49`，可以查看这些字节，并与嵌入签名列表中的偏移对照。仅凭额外字节无法判断其中是否有另一个文件。

程序从文件开头的 PNG 签名和 `IHDR` 开始，按[数据块长度](https://www.w3.org/TR/png-3/#5Chunk-layout)逐块定位。见到 `IDAT` 后，只有位于块边界、数据长度为零且 CRC 正确的 [`IEND`](https://www.w3.org/TR/png-3/#11IEND) 才会被当作结束标记。这样可以跳过其他块内恰好相同的字节。

`none` 表示文件恰好在结束块后终止。`unavailable` 表示无法确认结束位置，例如文件被截断或结束块的 CRC 不匹配。程序不校验中间块的 CRC，不解码像素，也不验证整张图片是否完好。

### 如何核对 RIFF 长度

在 WAV、WebP 或 AVI 文件中，先查看开头的 `RIFF` 标记。按 [RIFF 格式说明](https://learn.microsoft.com/en-us/windows/win32/xaudio2/resource-interchange-file-format--riff-)，偏移 `0x04` 处的 4 字节小端长度不含最初的 8 字节。例如，`24 01 00 00` 表示 292 字节，加上 8 后，首个 RIFF 块应占 300 字节，覆盖偏移 0 到 299。

如果文件共 304 字节，程序会显示 `RIFF size: 4 bytes after declared end at offset 300 (0x12C)`。可从该偏移查看多出的 4 字节。若文件只有 293 字节，`7 bytes short` 表示实际长度比声明少 7 字节，文件可能被截断，也可能是长度字段有误。

头部不足 12 字节或长度字段小于 4 时，程序显示 `unavailable`。部分[录音设备](https://www.vlsi.fi/fileadmin/datasheets/vs1063ds.pdf#page=62)会用 `0xFFFFFFFF` 暂代未知长度，程序遇到这个值也会跳过比较。

这项检查只比较首个 RIFF 块和文件总长。额外字节可能包含对齐填充，[OpenDML AVI](https://loc.gov/preservation/digital/formats/fdd/fdd000442.shtml) 也允许后续 RIFF 块。即使长度吻合，也不能证明内部数据完整。

### 如何核对 WAV 音频参数

看到 `WAVE format (declared): PCM, 2 channels, 44100 Hz, 16 bits/sample`，说明文件声明了双声道，每个声道每秒采样 44100 次，每个采样值占 16 位。可以在音频编辑器中分别查看左右声道的波形或频谱。

用十六进制编辑器核对时，从偏移 `0x0C` 开始按 [RIFF 子块长度和对齐规则](https://learn.microsoft.com/en-us/windows/win32/xaudio2/resource-interchange-file-format--riff-) 查找 `66 6D 74 20`（`fmt` 后跟一个空格）。每个子块有 8 字节的头部，数据长度为奇数时还要跳过 1 字节填充。下表的偏移从 [格式块的数据区](https://www.mmsp.ece.mcgill.ca/Documents/AudioFormats/WAVE/WAVE.html) 开始计算，数值按小端序读取。

| 相对偏移 | 示例字节 | 含义 |
| --- | --- | --- |
| `0x00` | `01 00` | PCM 格式标签 |
| `0x02` | `02 00` | 2 个声道 |
| `0x04` | `44 AC 00 00` | 44100 Hz |
| `0x0E` | `10 00` | 16 位 |

程序只检查文件开头的 RIFF/WAVE 中第一个 `fmt` 子块。格式标签为 `0x0001` 时显示上述参数，其他标签只显示编号。无法确认块边界、格式块不完整或任一参数为零时显示 `unavailable`。程序不解码音频，也不验证采样数据是否完整。

### 如何核对 SQLite 文件的页边界

SQLite 把主数据库文件分成大小相同的页。按 [SQLite 文件格式说明](https://www.sqlite.org/fileformat.html#page_size)，从偏移 `0x10` 读取两个字节，高位在前。页大小可以是 512 到 65536 之间的 2 的幂。例如，`10 00` 表示每页 4096 字节，`00 01` 特指 65536 字节。

假设每页 4096 字节。文件长 8192 字节时，`exact (2 pages)` 表示长度正好是两页。文件长 8196 字节时，`4 bytes from offset 8192 (0x2000) to EOF` 提示你在十六进制编辑器中跳到 `0x2000` 查看末尾 4 字节。如果文件长 8191 字节，`1 byte short of the next page boundary` 则提示还差 1 字节才满两页。

程序只对文件开头的 SQLite 签名做这项检查。文件不足 100 字节或页大小无效时显示 `unavailable`。长度未对齐可能源于截断或追加数据。即使长度对齐，也不能证明数据库完整。程序不解析表记录，也不执行 SQL。

### 如何定位被截断的字符串

假设一行以 `[offset 8190 (0x1FFE)]` 开头，末尾显示 `... [256 bytes total, 176 omitted]`。这条字符串共 256 字节，屏幕只显示了前 80 字节。用十六进制编辑器跳到偏移 `0x1FFE`，从这里选取 256 字节，就能看到完整内容。

### 如何查看 gzip 原文件名

将压缩包改名为 `unknown.bin` 后，文件头里仍可能保留原文件名。比如 `gzip original name at offset 10 (0xA): "a.c"` 表示从偏移 `0x0A` 开始读到了 `61 2E 63 00`。名字只有 3 个字节，常规 ASCII 字符串列表会跳过它。

按照 [RFC 1952 的 gzip 文件头说明](https://www.rfc-editor.org/rfc/rfc1952.html#section-2.3.1)，偏移 `0x03` 处的标志字节中，`FNAME` 位（`0x08`）表示存在以零字节结尾的文件名。若同时设置 `FEXTRA` 位（`0x04`），先从偏移 `0x0A` 读取两字节小端长度 `XLEN`，文件名从偏移 `12 + XLEN` 开始。

程序只检查文件开头的第一个 gzip 成员。`not declared` 表示没有设置文件名标志。`unavailable` 表示额外字段被截断，或直到文件末尾也没找到文件名结束符。预览最多显示 80 个原始字节，双引号、反斜杠和可打印 ASCII 范围以外的字节用 `\xHH` 表示。文件名可以伪造，程序不会将它用作路径，也不会解压数据。

### 如何读懂 ZIP 线索

一个 ZIP 里可以有多条记录。遇到多个匹配时，先查看压缩包的文件列表，再判断是否有嵌套文件。非零偏移处的提示按 [ZIP 格式规范](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) 中的记录名称显示。

| 字节 | 程序提示 | 如何理解 |
| --- | --- | --- |
| `50 4B 03 04` | ZIP local file header | 可能是同一压缩包中下一个文件的本地文件头。 |
| `50 4B 05 06` | ZIP end of central directory | 中央目录结束标记，非空压缩包也有这条记录。 |
| `50 4B 07 08` | ZIP data descriptor or spanning marker | 可能是流式写入时的数据描述符，也可能是分卷标记。 |

程序只比对字节并显示偏移，未验证 ZIP 目录结构。

## 编译与使用

需要 C99 编译器和 CMake 3.16 或更新版本。Windows 可使用 Visual Studio 的 C++ 编译工具、MinGW；Linux/macOS 可使用 GCC 或 Clang。

```sh
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

运行（Windows 多配置生成器的程序通常位于 `build/Release/misc-compass.exe`）：

```sh
./build/misc-compass path/to/challenge.bin
./build/misc-compass --help
./build/misc-compass --version
```

如文件名与 `--help` 或 `--version` 相同，可使用 `./build/misc-compass -- --version` 分析该文件。`--` 后必须跟文件名；文件名本身为 `--` 时使用 `./build/misc-compass -- --`。

分析、帮助或版本信息输出写入失败时，程序会报告错误并返回非零状态。

测试使用 Python 标准库生成带 BOM 的文本及 GIF、PNG、WAV、ZIP、gzip、bzip2 和 SQLite 文件，验证识别和只读行为。测试需要 Python 3，未安装 Python 时 CMake 不会注册测试。程序对文件流式读取，内存占用固定。大文件仍需完整读取，耗时随文件大小增长。

## 学习路线

从 `src/main.c` 开始，先理解二进制读取、数组和结构体，再研究频率统计与香农熵。

想了解嵌入签名扫描，可以先看 `index_signatures` 如何按首字节给规则分组。例如，`GIF87a` 和 `GIF89a` 都以 `G` 开头。扫描到这个字节时，`scan_embedded_start` 只需检查这一组规则。程序按起始偏移依次检查，保留最靠前的 10 个结果。读取结束时，它还会检查最后不足 16 字节的部分，避免漏掉紧贴文件末尾的短签名。

欢迎通过 Issue 提出可复现的问题或建议，通过 Pull Request 改进文档、测试和分析能力。

## 计划

- 更多格式及结构校验；可选中文输出。
- 将文件尾检查扩展到更多格式，并验证嵌入内容。
- 更清晰的分模块设计与可扩展规则。

这些是计划而非已有功能。请仅分析有权处理的文件。详见 [贡献指南](CONTRIBUTING.md) 和 [MIT 许可证](LICENSE)。
