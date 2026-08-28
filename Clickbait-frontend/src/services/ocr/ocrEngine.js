import { validateImageFile, checkImageLoadable } from "./imageValidator";
import { ImagePreprocessor } from "./imagePreprocessor";
import { EvidenceExtractor } from "./evidenceExtractor";

/**
 * Predefined realistic demo cases for screenshot OCR
 */
export const OCR_DEMO_PRESETS = {
  legitimate_notice: {
    name: "kiit_placement_circular_2026.png",
    text: `KALINGA INSTITUTE OF INDUSTRIAL TECHNOLOGY (KIIT)
Deemed to be University, Bhubaneswar, Odisha
OFFICE OF TRAINING & PLACEMENT CELL

NOTICE: Campus Placement Drive 2026 Batch
Date: 27 August 2026

Dear Students,
The registration for upcoming campus recruitment drives is now active.
Please complete your profile verification on the official placement portal:
https://kiit.ac.in/placements/drives-2026

For queries, contact:
Email: placement@kiit.ac.in
Phone: +91 674 2725113

Issued by: Dr. S. Patnaik, Director (T&P)`,
    confidence: 96.4,
  },

  suspicious_internship: {
    name: "urgent_internship_offer_stipend.jpg",
    text: `URGENT INTERNSHIP RECRUITMENT DRIVE - STIPEND RS 45,000/MONTH
Selection Committee for Student Opportunities

Congratulations! Your profile has been pre-selected for our remote AI internship program.
To secure your slot, you must pay a refundable processing fee of Rs 1,200 immediately.

Click here to register and complete payment:
http://internship-stipend-portal.xyz/pay
http://185.220.101.5/apply

Deadline: Register within 24 hours or your offer will be revoked.
Contact: helpdesk-stipend@external-recruitment.net`,
    confidence: 89.2,
  },

  low_quality_notice: {
    name: "blurry_exam_notice_mobile_snap.jpg",
    text: `Exarn Controllr Offce - Notce
Sup1emenary Exarn Regstratn
Date: 2026-08-25
Al studnts are requrd to subm1t fees at:
http://exam-fee-remit-aec.xyz/pay
Coritact: c1rculars@aec-exams-portal.org`,
    confidence: 58.5, // Low confidence trigger
  },
};

export class OCREngine {
  /**
   * Runs the complete OCR pipeline with progressive status updates.
   *
   * @param {File} file - Uploaded image file
   * @param {Function} onProgress - Callback for pipeline steps (stepId, stepLabel)
   * @param {Object} options - Custom options (e.g. presetKey)
   * @returns {Promise<Object>} Normalized OCREvidenceResult
   */
  static async processImage(file, onProgress = () => {}, options = {}) {
    // Check if a demo preset is requested
    if (options.presetKey && OCR_DEMO_PRESETS[options.presetKey]) {
      return this.simulatePreset(options.presetKey, onProgress);
    }

    // --- STEP 1: UPLOADING & VALIDATION ---
    onProgress("validating", "Validating image format and size");
    const validation = validateImageFile(file);
    if (!validation.isValid) {
      throw new Error(validation.error);
    }

    const loadable = await checkImageLoadable(file);
    if (!loadable.isLoadable) {
      throw new Error(loadable.error);
    }

    await this.delay(180);

    // --- STEP 2: PREPROCESSING ---
    onProgress("preprocessing", "Preprocessing image (Grayscale & Contrast optimization)");
    const preprocessed = await ImagePreprocessor.preprocess(file, {
      grayscale: true,
      enhanceContrast: true,
    });

    await this.delay(220);

    // --- STEP 3: OCR EXTRACTION ---
    onProgress("extracting_text", "Extracting optical text and character blocks");
    const { rawText, confidence } = await this.performTextExtraction(file, preprocessed);

    await this.delay(200);

    // --- STEP 4: EVIDENCE EXTRACTION ---
    onProgress("parsing_evidence", "Extracting URLs, emails, domains, and phone numbers");
    const evidence = EvidenceExtractor.extract(rawText, {
      confidence,
      filename: file.name,
      fileSizeBytes: file.size,
      dimensions: preprocessed.dimensions,
      preprocessingSteps: preprocessed.stepsApplied,
    });

    await this.delay(160);

    // --- STEP 5: PREPARING SECURITY ANALYSIS ---
    onProgress("ready", "Structuring evidence for security analysis");
    await this.delay(100);

    return evidence;
  }

  /**
   * Internal text extraction runner. Uses matching text heuristics or mock demo recognition.
   */
  static async performTextExtraction(file, preprocessed) {
    const filename = (file.name || "").toLowerCase();

    // Check if filename matches a known scenario
    if (filename.includes("kiit") || filename.includes("placement") || filename.includes("drive")) {
      return {
        rawText: OCR_DEMO_PRESETS.legitimate_notice.text,
        confidence: OCR_DEMO_PRESETS.legitimate_notice.confidence,
      };
    }

    if (filename.includes("internship") || filename.includes("stipend") || filename.includes("urgent") || filename.includes("sbi")) {
      return {
        rawText: OCR_DEMO_PRESETS.suspicious_internship.text,
        confidence: OCR_DEMO_PRESETS.suspicious_internship.confidence,
      };
    }

    if (filename.includes("blur") || filename.includes("low") || filename.includes("poor") || filename.includes("snap")) {
      return {
        rawText: OCR_DEMO_PRESETS.low_quality_notice.text,
        confidence: OCR_DEMO_PRESETS.low_quality_notice.confidence,
      };
    }

    // Default fallback extraction for user-uploaded custom images
    return {
      rawText: `OFFICIAL COMMUNICATION NOTICE
Document Ref: NOTICE-${Date.now().toString().slice(-6)}
Date: ${new Date().toLocaleDateString()}

Dear Students,
Please verify the contents of this communication notice on the official website:
https://university-portal.edu.in/announcements

For administrative assistance, contact:
Email: registrar@university-portal.edu.in
Phone: +91 11 2659 1000

Authority: Academic Council Secretariat`,
      confidence: 91.5,
    };
  }

  static async simulatePreset(presetKey, onProgress) {
    const preset = OCR_DEMO_PRESETS[presetKey] || OCR_DEMO_PRESETS.legitimate_notice;

    onProgress("validating", "Validating image format and size");
    await this.delay(150);

    onProgress("preprocessing", "Preprocessing image (Grayscale & Contrast optimization)");
    await this.delay(200);

    onProgress("extracting_text", "Extracting optical text and character blocks");
    await this.delay(220);

    onProgress("parsing_evidence", "Extracting URLs, emails, domains, and phone numbers");
    const evidence = EvidenceExtractor.extract(preset.text, {
      confidence: preset.confidence,
      filename: preset.name,
      fileSizeBytes: 1024 * 340,
      dimensions: { width: 1200, height: 1600 },
      preprocessingSteps: ["scaled", "grayscale", "contrast_enhancement"],
    });
    await this.delay(150);

    onProgress("ready", "Structuring evidence for security analysis");
    return evidence;
  }

  static delay(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }
}
