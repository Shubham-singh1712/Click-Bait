/**
 * Validates uploaded screenshot image files for OCR processing.
 * Rejects unsupported types, oversized files, empty files, and corrupted data with student-friendly errors.
 */

const SUPPORTED_MIME_TYPES = [
  "image/png",
  "image/jpeg",
  "image/jpg",
  "image/webp",
];

const MAX_FILE_SIZE_BYTES = 15 * 1024 * 1024; // 15 MB

export function validateImageFile(file) {
  if (!file) {
    return {
      isValid: false,
      error: "No image file selected. Please choose a notice screenshot.",
    };
  }

  if (file.size === 0) {
    return {
      isValid: false,
      error: "The uploaded file is empty (0 bytes). Please upload a valid screenshot image.",
    };
  }

  if (file.size > MAX_FILE_SIZE_BYTES) {
    const sizeMb = (file.size / (1024 * 1024)).toFixed(1);
    return {
      isValid: false,
      error: `File size (${sizeMb} MB) exceeds the 15 MB limit. Please compress or crop the screenshot.`,
    };
  }

  const fileType = (file.type || "").toLowerCase();
  const fileName = (file.name || "").toLowerCase();
  const hasSupportedExt =
    fileName.endsWith(".png") ||
    fileName.endsWith(".jpg") ||
    fileName.endsWith(".jpeg") ||
    fileName.endsWith(".webp");

  if (!SUPPORTED_MIME_TYPES.includes(fileType) && !hasSupportedExt) {
    return {
      isValid: false,
      error: "Unsupported file format. Please upload a PNG, JPG, or WebP screenshot image.",
    };
  }

  return {
    isValid: true,
    error: null,
    metadata: {
      name: file.name,
      size: file.size,
      type: file.type || "image/png",
    },
  };
}

export async function checkImageLoadable(file) {
  return new Promise((resolve) => {
    const img = new Image();
    const url = URL.createObjectURL(file);

    img.onload = () => {
      URL.revokeObjectURL(url);
      resolve({
        isLoadable: true,
        width: img.naturalWidth,
        height: img.naturalHeight,
        error: null,
      });
    };

    img.onerror = () => {
      URL.revokeObjectURL(url);
      resolve({
        isLoadable: false,
        width: 0,
        height: 0,
        error: "Corrupted or unreadable image file. Please try another screenshot.",
      });
    };

    img.src = url;
  });
}
