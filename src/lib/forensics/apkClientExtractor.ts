import JSZip from "jszip";

/**
 * Maximum raw binary size (~3 MB -> ~4 MB base64) safe inside Vercel's
 * 4.5 MB serverless request payload cap.
 */
export const MAX_SERVERLESS_UPLOAD_BYTES = 3 * 1024 * 1024;

const MAX_EOCD_SEARCH_BYTES = 65_557; // 22-byte EOCD + 65,535-byte max ZIP comment
const MAX_CENTRAL_DIR_BYTES = 32 * 1024 * 1024;
const MAX_MANIFEST_SLICE_BYTES = 10 * 1024 * 1024;

const EOCD_SIG = 0x06054b50;
const ZIP64_LOCATOR_SIG = 0x07064b50;
const ZIP64_EOCD_SIG = 0x06064b50;
const CD_ENTRY_SIG = 0x02014b50;
const LOCAL_HEADER_SIG = 0x04034b50;

export interface SliceableBlob {
  readonly size: number;
  slice(start?: number, end?: number): {
    arrayBuffer(): Promise<ArrayBuffer>;
  };
}

export type ApkClientExtractErrorCode =
  | "EMPTY_FILE"
  | "INVALID_ARCHIVE"
  | "MANIFEST_NOT_FOUND"
  | "DECOMPRESSION_FAILED"
  | "PAYLOAD_TOO_LARGE";

export type LightweightApkResult =
  | {
      ok: true;
      lightweightBase64: string;
      lightweightSizeBytes: number;
      originalSizeBytes: number;
      manifestSizeBytes: number;
      hasDexBytecode: boolean;
      nestedApkName: string | null;
      embeddedApks: string[];
      extractionMode: "SLICE_MANIFEST_ONLY" | "FULL_SMALL_ARCHIVE";
    }
  | {
      ok: false;
      error: {
        code: ApkClientExtractErrorCode;
        message: string;
      };
    };

interface ZipCentralEntry {
  name: string;
  isDir: boolean;
  compressionMethod: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
}

function uint8ToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToUint8(base64: string): Uint8Array {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(base64, "base64"));
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function readBlobRange(
  blob: SliceableBlob,
  start: number,
  end: number,
): Promise<Uint8Array> {
  const clampedStart = Math.max(0, start);
  const clampedEnd = Math.min(blob.size, end);
  if (clampedEnd <= clampedStart) {
    return new Uint8Array(0);
  }
  const buf = await blob.slice(clampedStart, clampedEnd).arrayBuffer();
  return new Uint8Array(buf);
}

function createSubSliceableBlob(
  parent: SliceableBlob,
  offset: number,
  length: number,
): SliceableBlob {
  const safeLength = Math.max(0, Math.min(length, parent.size - offset));
  return {
    size: safeLength,
    slice(start = 0, end = safeLength) {
      const s = Math.max(0, Math.min(start, safeLength));
      const e = Math.max(s, Math.min(end, safeLength));
      return parent.slice(offset + s, offset + e);
    },
  };
}

async function inflateRawBytes(compressed: Uint8Array): Promise<Uint8Array> {
  if (typeof DecompressionStream !== "function") {
    throw new Error(
      "DecompressionStream('deflate-raw') is not supported in this runtime.",
    );
  }
  const copy = new Uint8Array(compressed.byteLength);
  copy.set(compressed);

  const sourceStream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(copy);
      controller.close();
    },
  });

  const decompressedStream = sourceStream.pipeThrough(
    new DecompressionStream("deflate-raw") as unknown as TransformStream<
      Uint8Array,
      Uint8Array
    >,
  );
  const buf = await new Response(decompressedStream).arrayBuffer();
  return new Uint8Array(buf);
}

async function readCentralDirectoryMeta(blob: SliceableBlob): Promise<{
  cdOffset: number;
  cdSize: number;
}> {
  const tailStart = Math.max(0, blob.size - MAX_EOCD_SEARCH_BYTES);
  const tail = await readBlobRange(blob, tailStart, blob.size);
  if (tail.length < 22) {
    throw new Error("File is smaller than a valid ZIP End-of-Central-Directory.");
  }

  const tailView = new DataView(tail.buffer, tail.byteOffset, tail.byteLength);
  let eocdLocalOffset = -1;

  for (let pos = tail.length - 22; pos >= 0; pos--) {
    if (tailView.getUint32(pos, true) !== EOCD_SIG) continue;
    const commentLen = tailView.getUint16(pos + 20, true);
    if (pos + 22 + commentLen === tail.length) {
      eocdLocalOffset = pos;
      break;
    }
  }

  if (eocdLocalOffset === -1) {
    throw new Error("ZIP End-of-Central-Directory signature not found.");
  }

  const totalEntries32 = tailView.getUint16(eocdLocalOffset + 10, true);
  let cdSize = tailView.getUint32(eocdLocalOffset + 12, true);
  let cdOffset = tailView.getUint32(eocdLocalOffset + 16, true);
  const eocdAbsOffset = tailStart + eocdLocalOffset;

  // Handle ZIP64 archives if 32-bit fields carry sentinel markers
  if (
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff ||
    totalEntries32 === 0xffff
  ) {
    if (eocdAbsOffset < 20) {
      throw new Error("Truncated ZIP64 End-of-Central-Directory locator.");
    }
    const locator = await readBlobRange(
      blob,
      eocdAbsOffset - 20,
      eocdAbsOffset,
    );
    const locView = new DataView(
      locator.buffer,
      locator.byteOffset,
      locator.byteLength,
    );
    if (locView.getUint32(0, true) !== ZIP64_LOCATOR_SIG) {
      throw new Error("Invalid ZIP64 locator signature.");
    }
    const zip64EocdOffset = Number(locView.getBigUint64(8, true));
    const z64 = await readBlobRange(
      blob,
      zip64EocdOffset,
      zip64EocdOffset + 56,
    );
    if (z64.length < 56) {
      throw new Error("Truncated ZIP64 End-of-Central-Directory record.");
    }
    const z64View = new DataView(z64.buffer, z64.byteOffset, z64.byteLength);
    if (z64View.getUint32(0, true) !== ZIP64_EOCD_SIG) {
      throw new Error("Invalid ZIP64 End-of-Central-Directory signature.");
    }
    cdSize = Number(z64View.getBigUint64(40, true));
    cdOffset = Number(z64View.getBigUint64(48, true));
  }

  if (
    !Number.isSafeInteger(cdOffset) ||
    !Number.isSafeInteger(cdSize) ||
    cdSize <= 0 ||
    cdSize > MAX_CENTRAL_DIR_BYTES ||
    cdOffset < 0 ||
    cdOffset + cdSize > blob.size
  ) {
    throw new Error("ZIP Central Directory bounds are invalid or oversized.");
  }

  return { cdOffset, cdSize };
}

function parseCentralDirectoryEntries(cdBytes: Uint8Array): ZipCentralEntry[] {
  const view = new DataView(
    cdBytes.buffer,
    cdBytes.byteOffset,
    cdBytes.byteLength,
  );
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const entries: ZipCentralEntry[] = [];

  let cursor = 0;
  while (cursor + 46 <= cdBytes.length) {
    const sig = view.getUint32(cursor, true);
    if (sig !== CD_ENTRY_SIG) {
      break;
    }

    const compressionMethod = view.getUint16(cursor + 10, true);
    let compressedSize = view.getUint32(cursor + 20, true);
    let uncompressedSize = view.getUint32(cursor + 24, true);
    const nameLen = view.getUint16(cursor + 28, true);
    const extraLen = view.getUint16(cursor + 30, true);
    const commentLen = view.getUint16(cursor + 32, true);
    let localHeaderOffset = view.getUint32(cursor + 42, true);

    const nameStart = cursor + 46;
    const extraStart = nameStart + nameLen;
    const nextCursor = extraStart + extraLen + commentLen;
    if (nextCursor > cdBytes.length) {
      break;
    }

    const name = decoder.decode(cdBytes.subarray(nameStart, extraStart));

    // Resolve ZIP64 extra field (0x0001) when any 32-bit size/offset overflows
    if (
      uncompressedSize === 0xffffffff ||
      compressedSize === 0xffffffff ||
      localHeaderOffset === 0xffffffff
    ) {
      let exPos = extraStart;
      const exEnd = extraStart + extraLen;
      while (exPos + 4 <= exEnd) {
        const headerId = view.getUint16(exPos, true);
        const dataSize = view.getUint16(exPos + 2, true);
        const valStart = exPos + 4;
        if (headerId === 0x0001 && valStart + dataSize <= exEnd) {
          let fieldPos = valStart;
          if (uncompressedSize === 0xffffffff && fieldPos + 8 <= valStart + dataSize) {
            uncompressedSize = Number(view.getBigUint64(fieldPos, true));
            fieldPos += 8;
          }
          if (compressedSize === 0xffffffff && fieldPos + 8 <= valStart + dataSize) {
            compressedSize = Number(view.getBigUint64(fieldPos, true));
            fieldPos += 8;
          }
          if (localHeaderOffset === 0xffffffff && fieldPos + 8 <= valStart + dataSize) {
            localHeaderOffset = Number(view.getBigUint64(fieldPos, true));
          }
          break;
        }
        exPos = valStart + dataSize;
      }
    }

    entries.push({
      name,
      isDir: name.endsWith("/"),
      compressionMethod,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
    });

    cursor = nextCursor;
  }

  return entries;
}

async function readZipEntryPayload(
  blob: SliceableBlob,
  entry: ZipCentralEntry,
  maxBytes: number,
): Promise<Uint8Array> {
  if (entry.compressedSize > maxBytes || entry.uncompressedSize > maxBytes) {
    throw new Error(
      `Entry "${entry.name}" (${entry.uncompressedSize} bytes) exceeds extraction limit (${maxBytes} bytes).`,
    );
  }

  const localHeader = await readBlobRange(
    blob,
    entry.localHeaderOffset,
    entry.localHeaderOffset + 30,
  );
  if (localHeader.length < 30) {
    throw new Error(`Truncated local ZIP header for "${entry.name}".`);
  }

  const lhView = new DataView(
    localHeader.buffer,
    localHeader.byteOffset,
    localHeader.byteLength,
  );
  if (lhView.getUint32(0, true) !== LOCAL_HEADER_SIG) {
    throw new Error(`Invalid local ZIP header signature for "${entry.name}".`);
  }

  const localNameLen = lhView.getUint16(26, true);
  const localExtraLen = lhView.getUint16(28, true);
  const dataStart = entry.localHeaderOffset + 30 + localNameLen + localExtraLen;
  const compressedBytes = await readBlobRange(
    blob,
    dataStart,
    dataStart + entry.compressedSize,
  );

  if (compressedBytes.length !== entry.compressedSize) {
    throw new Error(`Unexpected EOF while slicing "${entry.name}".`);
  }

  if (entry.compressionMethod === 0) {
    return compressedBytes;
  }
  if (entry.compressionMethod === 8) {
    return inflateRawBytes(compressedBytes);
  }

  throw new Error(
    `Unsupported ZIP compression method (${entry.compressionMethod}) for "${entry.name}".`,
  );
}

async function extractSliceInternal(
  blob: SliceableBlob,
  archiveName: string,
  nestingDepth: number,
): Promise<LightweightApkResult> {
  if (blob.size <= 0) {
    return {
      ok: false,
      error: {
        code: "EMPTY_FILE",
        message: `Selected file "${archiveName}" is empty.`,
      },
    };
  }

  let cdMeta: { cdOffset: number; cdSize: number };
  try {
    cdMeta = await readCentralDirectoryMeta(blob);
  } catch (err) {
    return {
      ok: false,
      error: {
        code: "INVALID_ARCHIVE",
        message:
          err instanceof Error
            ? `Unable to parse "${archiveName}" as a valid APK/ZIP archive: ${err.message}`
            : `Unable to parse "${archiveName}" as a valid APK/ZIP archive.`,
      },
    };
  }

  const cdBytes = await readBlobRange(
    blob,
    cdMeta.cdOffset,
    cdMeta.cdOffset + cdMeta.cdSize,
  );
  const entries = parseCentralDirectoryEntries(cdBytes);
  if (entries.length === 0) {
    return {
      ok: false,
      error: {
        code: "INVALID_ARCHIVE",
        message: `No ZIP directory entries found inside "${archiveName}".`,
      },
    };
  }

  const embeddedApks = entries
    .filter((e) => !e.isDir && e.name.toLowerCase().endsWith(".apk"))
    .map((e) => e.name);

  const manifestEntry = entries.find(
    (e) => !e.isDir && e.name.toLowerCase() === "androidmanifest.xml",
  );

  // Support .zip wrappers containing an .apk without loading the full archive
  if (!manifestEntry && embeddedApks.length > 0 && nestingDepth === 0) {
    const nestedName = embeddedApks[0];
    const nestedEntry = entries.find((e) => e.name === nestedName)!;

    if (nestedEntry.compressionMethod === 0) {
      const localHeader = await readBlobRange(
        blob,
        nestedEntry.localHeaderOffset,
        nestedEntry.localHeaderOffset + 30,
      );
      if (localHeader.length < 30) {
        return {
          ok: false,
          error: {
            code: "INVALID_ARCHIVE",
            message: `Invalid local header for nested APK "${nestedName}".`,
          },
        };
      }
      const lhView = new DataView(
        localHeader.buffer,
        localHeader.byteOffset,
        localHeader.byteLength,
      );
      const dataStart =
        nestedEntry.localHeaderOffset +
        30 +
        lhView.getUint16(26, true) +
        lhView.getUint16(28, true);

      const nestedSubBlob = createSubSliceableBlob(
        blob,
        dataStart,
        nestedEntry.compressedSize,
      );
      const nestedRes = await extractSliceInternal(
        nestedSubBlob,
        nestedName,
        nestingDepth + 1,
      );
      if (!nestedRes.ok) return nestedRes;

      // Wrap lightweight inner APK under nestedName so server records nestedApkName
      const outerWrap = new JSZip();
      outerWrap.file(nestedName, base64ToUint8(nestedRes.lightweightBase64));
      const wrappedBytes = await outerWrap.generateAsync({
        type: "uint8array",
        compression: "DEFLATE",
      });
      return {
        ...nestedRes,
        lightweightBase64: uint8ToBase64(wrappedBytes),
        lightweightSizeBytes: wrappedBytes.length,
        originalSizeBytes: blob.size,
        nestedApkName: nestedName,
        embeddedApks,
      };
    }

    if (nestedEntry.compressedSize <= 16 * 1024 * 1024) {
      try {
        const nestedBytes = await readZipEntryPayload(
          blob,
          nestedEntry,
          32 * 1024 * 1024,
        );
        const nestedBlob = new Blob([
          nestedBytes.buffer.slice(
            nestedBytes.byteOffset,
            nestedBytes.byteOffset + nestedBytes.byteLength,
          ) as ArrayBuffer,
        ]);
        const nestedRes = await extractSliceInternal(
          nestedBlob,
          nestedName,
          nestingDepth + 1,
        );
        if (!nestedRes.ok) return nestedRes;

        const outerWrap = new JSZip();
        outerWrap.file(nestedName, base64ToUint8(nestedRes.lightweightBase64));
        const wrappedBytes = await outerWrap.generateAsync({
          type: "uint8array",
          compression: "DEFLATE",
        });
        return {
          ...nestedRes,
          lightweightBase64: uint8ToBase64(wrappedBytes),
          lightweightSizeBytes: wrappedBytes.length,
          originalSizeBytes: blob.size,
          nestedApkName: nestedName,
          embeddedApks,
        };
      } catch (err) {
        return {
          ok: false,
          error: {
            code: "DECOMPRESSION_FAILED",
            message:
              err instanceof Error
                ? err.message
                : `Unable to decompress nested APK "${nestedName}".`,
          },
        };
      }
    }

    return {
      ok: false,
      error: {
        code: "PAYLOAD_TOO_LARGE",
        message: `Nested compressed APK "${nestedName}" inside "${archiveName}" is too large to decompress in-browser. Unzip it first and upload the .apk directly.`,
      },
    };
  }

  if (!manifestEntry) {
    return {
      ok: false,
      error: {
        code: "MANIFEST_NOT_FOUND",
        message: `No AndroidManifest.xml (or embedded .apk) found inside "${archiveName}".`,
      },
    };
  }

  let manifestBytes: Uint8Array;
  try {
    manifestBytes = await readZipEntryPayload(
      blob,
      manifestEntry,
      MAX_MANIFEST_SLICE_BYTES,
    );
  } catch (err) {
    return {
      ok: false,
      error: {
        code: "DECOMPRESSION_FAILED",
        message:
          err instanceof Error
            ? `Failed to extract AndroidManifest.xml: ${err.message}`
            : "Failed to extract AndroidManifest.xml.",
      },
    };
  }

  const hasDexBytecode = entries.some(
    (e) => !e.isDir && /^classes\d*\.dex$/i.test(e.name),
  );

  const lightweightZip = new JSZip();
  lightweightZip.file("AndroidManifest.xml", manifestBytes);
  if (hasDexBytecode) {
    lightweightZip.file("classes.dex", new Uint8Array(0));
  }

  const lightweightBytes = await lightweightZip.generateAsync({
    type: "uint8array",
    compression: "DEFLATE",
    compressionOptions: { level: 6 },
  });

  if (lightweightBytes.length > MAX_SERVERLESS_UPLOAD_BYTES) {
    return {
      ok: false,
      error: {
        code: "PAYLOAD_TOO_LARGE",
        message: `Extracted manifest from "${archiveName}" (${Math.round(lightweightBytes.length / 1024)} KB) exceeds the serverless upload cap.`,
      },
    };
  }

  return {
    ok: true,
    lightweightBase64: uint8ToBase64(lightweightBytes),
    lightweightSizeBytes: lightweightBytes.length,
    originalSizeBytes: blob.size,
    manifestSizeBytes: manifestBytes.length,
    hasDexBytecode,
    nestedApkName: null,
    embeddedApks,
    extractionMode: "SLICE_MANIFEST_ONLY",
  };
}

/**
 * Extracts ONLY `AndroidManifest.xml` (and DEX presence) from `.apk` or `.zip` files
 * using `Blob.slice()`, avoiding OOM browser crashes on 100 MB - 2 GB+ Android packages
 * and keeping the uploaded payload well within Vercel's 4.5 MB request body limit.
 */
export async function extractLightweightApkFromBlob(
  blob: SliceableBlob,
  archiveName = "upload.apk",
): Promise<LightweightApkResult> {
  if (blob.size <= 0) {
    return {
      ok: false,
      error: {
        code: "EMPTY_FILE",
        message: `Selected file "${archiveName}" is empty.`,
      },
    };
  }

  // Try zero-copy Blob.slice() manifest extraction first for all archive sizes
  const sliced = await extractSliceInternal(blob, archiveName, 0);
  if (sliced.ok || blob.size > 2 * 1024 * 1024) {
    return sliced;
  }

  // Fallback for small (<2 MB) archives with unusual headers
  const fullBytes = await readBlobRange(blob, 0, blob.size);
  return {
    ok: true,
    lightweightBase64: uint8ToBase64(fullBytes),
    lightweightSizeBytes: fullBytes.length,
    originalSizeBytes: blob.size,
    manifestSizeBytes: fullBytes.length,
    hasDexBytecode: false,
    nestedApkName: null,
    embeddedApks: [],
    extractionMode: "FULL_SMALL_ARCHIVE",
  };
}
