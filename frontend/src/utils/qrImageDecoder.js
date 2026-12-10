import jsQR from "jsqr";
import { Html5Qrcode } from "html5-qrcode";

const ALLOWED_IMAGE_TYPES = new Set(["image/png", "image/jpeg", "image/webp"]);
const ALLOWED_IMAGE_EXT = /\.(png|jpe?g|webp)$/i;
const QUIET_ZONE_PX = 24;
const MAX_FIRST_PASS_SIDE = 1400;
const RETRY_SIDE = 800;

function loadImageFromFile(file) {
  return new Promise((resolve, reject) => {
    const objectUrl = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      URL.revokeObjectURL(objectUrl);
      resolve(img);
    };
    img.onerror = (err) => {
      URL.revokeObjectURL(objectUrl);
      reject(err);
    };
    img.src = objectUrl;
  });
}

function decodeWithJsQr(img, targetWidth, targetHeight, smooth) {
  const canvas = document.createElement("canvas");
  canvas.width = targetWidth + QUIET_ZONE_PX * 2;
  canvas.height = targetHeight + QUIET_ZONE_PX * 2;

  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) {
    throw new Error("Canvas 2D context is unavailable in this browser.");
  }

  ctx.fillStyle = "#FFFFFF";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.imageSmoothingEnabled = smooth;
  if (smooth) {
    ctx.imageSmoothingQuality = "high";
  }
  ctx.drawImage(img, QUIET_ZONE_PX, QUIET_ZONE_PX, targetWidth, targetHeight);

  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const result = jsQR(imageData.data, imageData.width, imageData.height, {
    inversionAttempts: "attemptBoth",
  });
  return result?.data ? result.data : null;
}

/**
 * Decode a QR image file using jsQR with white-padded canvas preprocessing,
 * falling back to html5-qrcode scanFile() only if jsQR returns null.
 */
export async function decodeQrImageFile(file, fallbackContainerId) {
  if (!file) {
    throw new Error("No image file was provided.");
  }

  const mimeOk = ALLOWED_IMAGE_TYPES.has((file.type || "").toLowerCase());
  const extOk = ALLOWED_IMAGE_EXT.test(file.name || "");
  if (!mimeOk && !extOk) {
    throw new Error("Unsupported image format. Please upload a PNG, JPG, JPEG, or WEBP file.");
  }

  try {
    const img = await loadImageFromFile(file);
    const width = img.naturalWidth;
    const height = img.naturalHeight;
    if (!width || !height) {
      throw new Error("Loaded image has invalid dimensions.");
    }

    const maxSide = Math.max(width, height);
    const firstScale = Math.min(1, MAX_FIRST_PASS_SIDE / maxSide);
    const firstW = Math.max(1, Math.round(width * firstScale));
    const firstH = Math.max(1, Math.round(height * firstScale));

    const firstPass = decodeWithJsQr(img, firstW, firstH, firstScale < 1);
    if (firstPass) {
      return firstPass;
    }

    const retryScale = RETRY_SIDE / maxSide;
    const retryW = Math.max(1, Math.round(width * retryScale));
    const retryH = Math.max(1, Math.round(height * retryScale));
    if (retryW !== firstW || retryH !== firstH) {
      const retryPass = decodeWithJsQr(img, retryW, retryH, retryScale < 1);
      if (retryPass) {
        return retryPass;
      }
    }
  } catch (err) {
    console.error("jsQR preprocessing/decode error:", err);
    if (err instanceof Error && err.message.startsWith("Unsupported image format")) {
      throw err;
    }
  }

  if (!fallbackContainerId) {
    throw new Error("Could not decode a QR code from the selected image.");
  }

  const fallbackScanner = new Html5Qrcode(fallbackContainerId);
  try {
    const fallbackDecoded = await fallbackScanner.scanFile(file, false);
    if (fallbackDecoded) {
      return fallbackDecoded;
    }
  } catch (err) {
    console.error("html5-qrcode scanFile fallback error:", err);
  } finally {
    try {
      fallbackScanner.clear();
    } catch {
      // Ignore clear errors after failed scanFile.
    }
  }

  throw new Error("Could not decode a QR code from the selected image.");
}
