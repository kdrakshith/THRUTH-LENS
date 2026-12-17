import hmac
import hashlib
from PIL import Image
from config import Config
from models.watermarking import WatermarkModelManager
from database import RegisteredImage, get_db

class WatermarkingService:
    """
    High-level Watermarking Service using PyTorch Deep Learning CNN.
    Generates secure cryptographic payloads, embeds them invisibly,
    and extracts/verifies payloads from query images.
    """

    @staticmethod
    def generate_payload_from_id(image_id):
        """
        Derives a tamper-resistant 64-bit binary watermark payload
        from the Image ID combined with the private server secret salt.
        Never reveals the secret salt.
        """
        h = hmac.new(
            Config.SECRET_SALT.encode('utf-8'),
            image_id.encode('utf-8'),
            hashlib.sha256
        ).digest()
        # Take first 8 bytes (64 bits)
        first_8_bytes = h[:8]
        binary_str = ''.join(format(byte, '08b') for byte in first_8_bytes)
        return binary_str

    @staticmethod
    def embed_watermark(pil_image, image_id):
        """
        Embeds DL watermark into original PIL image.
        Returns:
            watermarked_pil: PIL Image
            payload_bin: 64-character binary string
            metrics: dict with PSNR and MSE
        """
        payload_bin = WatermarkingService.generate_payload_from_id(image_id)
        manager = WatermarkModelManager.get_instance()
        watermarked_pil, metrics = manager.embed_watermark(pil_image, payload_bin)
        return watermarked_pil, payload_bin, metrics

    @staticmethod
    def extract_and_verify(pil_image, expected_image_id=None):
        """
        Extracts watermark from image and performs authentication.
        If expected_image_id is provided, verifies against its expected payload.
        Otherwise, tests against all registered database records.
        """
        manager = WatermarkModelManager.get_instance()
        extracted_bits, raw_conf, pred_probs = manager.extract_watermark(pil_image)

        db = get_db()
        try:
            # Case 1: An expected registered image was already identified
            if expected_image_id:
                expected_payload = WatermarkingService.generate_payload_from_id(expected_image_id)
                # Compute Bit Accuracy & Bit Error Rate (BER)
                matching_bits = sum(1 for e, a in zip(expected_payload, extracted_bits) if e == a)
                bit_accuracy = (matching_bits / 64.0) * 100.0
                ber = 1.0 - (matching_bits / 64.0)

                # Statistically significant detection threshold (random is 50%, >57.8% is signal)
                is_verified = bit_accuracy >= 58.0
                is_intact = bit_accuracy >= 80.0

                return {
                    'watermark_detected': is_verified,
                    'is_intact': is_intact,
                    'confidence': round(bit_accuracy, 2),
                    'bit_accuracy': round(bit_accuracy, 2),
                    'ber': round(ber, 4),
                    'extracted_payload': extracted_bits,
                    'matched_image_id': expected_image_id if is_verified else None,
                    'explanation': (
                        f"Watermark intact with {bit_accuracy:.1f}% bit accuracy (BER {ber:.3f})."
                        if is_intact else
                        f"Watermark signal detected but degraded to {bit_accuracy:.1f}% (BER {ber:.3f}) due to image editing/compression."
                        if is_verified else
                        f"Watermark absent or destroyed ({bit_accuracy:.1f}% match)."
                    )
                }

            # Case 2: No expected image yet; scan database for registered watermark match
            all_records = db.query(RegisteredImage).all()
            best_match_record = None
            best_accuracy = 0.0

            for rec in all_records:
                expected_p = WatermarkingService.generate_payload_from_id(rec.image_id)
                matching_bits = sum(1 for e, a in zip(expected_p, extracted_bits) if e == a)
                acc = (matching_bits / 64.0) * 100.0
                if acc > best_accuracy:
                    best_accuracy = acc
                    best_match_record = rec

            # Statistically robust blind-scan threshold (48/64 = 75.0% bits has p < 3.3e-5 per record)
            if best_match_record and best_accuracy >= 75.0:
                ber = 1.0 - (best_accuracy / 100.0)
                is_intact = best_accuracy >= 80.0
                return {
                    'watermark_detected': True,
                    'is_intact': is_intact,
                    'confidence': round(best_accuracy, 2),
                    'bit_accuracy': round(best_accuracy, 2),
                    'ber': round(ber, 4),
                    'extracted_payload': extracted_bits,
                    'matched_image_id': best_match_record.image_id,
                    'explanation': (
                        f"Recovered intact watermark matching registered image {best_match_record.image_id} with {best_accuracy:.1f}% accuracy."
                        if is_intact else
                        f"Recovered degraded watermark signal for registered image {best_match_record.image_id} with {best_accuracy:.1f}% accuracy (tampering indicated)."
                    )
                }

            # Case 3: No valid watermark found (unregistered or unwatermarked image)
            return {
                'watermark_detected': False,
                'confidence': round(raw_conf * 0.4, 2),  # baseline signal noise
                'bit_accuracy': round(best_accuracy, 2) if best_match_record else 0.0,
                'ber': 0.5,
                'extracted_payload': extracted_bits,
                'matched_image_id': None,
                'explanation': "No valid TruthLens digital watermark pattern detected."
            }
        finally:
            db.close()
