import jpeg from "jpeg-js";
import { PNG } from "pngjs";
import {
  inspectUpiQrRgba,
  type UpiInspectionResult,
} from "@/lib/forensics/upiQrInspector";

if (typeof window !== "undefined") {
  throw new Error(
    "upiQrServerDecoder must only be executed in a server runtime.",
  );
}

const MAX_QR_IMAGE_BYTES = 10 * 1024 * 1024;

function isPngBuffer(buf: Uint8Array): boolean {
  return (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  );
}

function isJpegBuffer(buf: Uint8Array): boolean {
  return buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
}

/**
 * Server-side PNG/JPEG buffer QR decoder and UPI pre-flight fraud inspector.
 */
export function inspectUpiQrImageBuffer(
  input: Uint8Array | ArrayBuffer,
): UpiInspectionResult {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);

  if (!bytes || bytes.length === 0) {
    return {
      ok: false,
      error: {
        code: "EMPTY_IMAGE",
        message: "Uploaded QR image buffer is empty.",
      },
    };
  }

  if (bytes.length > MAX_QR_IMAGE_BYTES) {
    return {
      ok: false,
      error: {
        code: "IMAGE_DECODE_FAILED",
        message: `QR image exceeds maximum allowed size (${MAX_QR_IMAGE_BYTES} bytes).`,
      },
    };
  }

  try {
    if (isPngBuffer(bytes)) {
      const png = PNG.sync.read(Buffer.from(bytes));
      const rgba = new Uint8ClampedArray(
        png.data.buffer,
        png.data.byteOffset,
        png.data.byteLength,
      );
      return inspectUpiQrRgba(rgba, png.width, png.height);
    }

    if (isJpegBuffer(bytes)) {
      const decoded = jpeg.decode(bytes, {
        useTArray: true,
        formatAsRGBA: true,
      });
      const rgba = new Uint8ClampedArray(
        decoded.data.buffer,
        decoded.data.byteOffset,
        decoded.data.byteLength,
      );
      return inspectUpiQrRgba(rgba, decoded.width, decoded.height);
    }

    return {
      ok: false,
      error: {
        code: "IMAGE_DECODE_FAILED",
        message:
          "Unsupported server image signature. Upload a valid PNG or JPEG QR image (or decode WebP/SVG in browser Canvas).",
      },
    };
  } catch (err) {
    return {
      ok: false,
      error: {
        code: "IMAGE_DECODE_FAILED",
        message:
          err instanceof Error
            ? `Failed to decode QR image buffer: ${err.message}`
            : "Failed to decode QR image buffer.",
      },
    };
  }
}
