/**
 * Modular Image Preprocessing Pipeline using HTML5 Canvas.
 * Enhances document contrast, converts to grayscale, and normalizes dimensions
 * to maximize OCR recognition accuracy without mutating the original image.
 */

export class ImagePreprocessor {
  /**
   * Preprocesses an image file and returns an off-screen canvas and data URL
   */
  static async preprocess(file, options = {}) {
    const {
      maxWidth = 2000,
      maxHeight = 2000,
      grayscale = true,
      enhanceContrast = true,
      binarize = false,
    } = options;

    const img = await this.loadImage(file);
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d", { willReadFrequently: true });

    // 1. Aspect Ratio Preserving Scaling
    let { width, height } = img;
    if (width > maxWidth || height > maxHeight) {
      const ratio = Math.min(maxWidth / width, maxHeight / height);
      width = Math.round(width * ratio);
      height = Math.round(height * ratio);
    }

    canvas.width = width;
    canvas.height = height;

    // Draw base image
    ctx.drawImage(img, 0, 0, width, height);

    const stepsApplied = ["scaled"];

    // 2. Pixel Manipulation (Grayscale & Contrast)
    if (grayscale || enhanceContrast || binarize) {
      const imgData = ctx.getImageData(0, 0, width, height);
      const data = imgData.data;

      // Grayscale & Contrast
      for (let i = 0; i < data.length; i += 4) {
        const r = data[i];
        const g = data[i + 1];
        const b = data[i + 2];

        // Luminance grayscale
        let gray = 0.299 * r + 0.587 * g + 0.114 * b;

        // Contrast enhancement (stretch histogram slightly)
        if (enhanceContrast) {
          gray = (gray - 128) * 1.25 + 128;
          gray = Math.max(0, Math.min(255, gray));
        }

        // Optional Binarization
        if (binarize) {
          gray = gray > 140 ? 255 : 0;
        }

        data[i] = gray;
        data[i + 1] = gray;
        data[i + 2] = gray;
      }

      ctx.putImageData(imgData, 0, 0);
      if (grayscale) stepsApplied.push("grayscale");
      if (enhanceContrast) stepsApplied.push("contrast_enhancement");
      if (binarize) stepsApplied.push("adaptive_binarization");
    }

    return {
      canvas,
      dataUrl: canvas.toDataURL("image/png"),
      dimensions: { width, height },
      stepsApplied,
    };
  }

  static loadImage(file) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      const url = URL.createObjectURL(file);

      img.onload = () => {
        URL.revokeObjectURL(url);
        resolve(img);
      };

      img.onerror = (e) => {
        URL.revokeObjectURL(url);
        reject(new Error("Failed to decode image data into Canvas."));
      };

      img.src = url;
    });
  }
}
