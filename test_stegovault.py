"""Regression tests scoped to locally generated image and file fixtures."""
import math
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import numpy as np
from PIL import Image

import stegovault as sv


class StegoVaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cover = self.root / "cover.png"
        self.out = self.root / "encoded.png"
        self.password = "test-only passphrase 🛡"
        rng = np.random.default_rng(42)
        self.rgb = rng.integers(0, 256, (80, 90, 3), dtype=np.uint8)
        Image.fromarray(self.rgb).save(self.cover)

    def embed(self, text="Hello, 世界! नमस्ते\nSecond line 🔒"):
        return sv.encode_text(self.cover, text, self.out, self.password)

    def mutate(self, channel):
        image = np.array(Image.open(self.out))
        image.reshape(-1)[channel] ^= np.uint8(1)
        Image.fromarray(image).save(self.out)

    def test_unicode_multiline(self):
        message = "Hello, 世界! नमस्ते\nSecond line 🔒"
        self.embed(message)
        self.assertEqual(sv.extract_payload(self.out, self.password).text, message)

    def test_empty_text(self):
        self.embed("")
        self.assertEqual(sv.extract_payload(self.out, self.password).data, b"")

    def test_binary_file_roundtrip(self):
        secret = self.root / "ফাইল.zip"
        data = bytes(range(256)) * 3
        secret.write_bytes(data)
        sv.encode_file(self.cover, secret, self.out, self.password)
        p = sv.extract_payload(self.out, self.password)
        self.assertEqual((p.kind, p.filename, p.data), ("file", secret.name, data))
        recovered = self.root / "recovered.zip"
        sv.save_payload(p, recovered, source_image=self.out)
        self.assertEqual(recovered.read_bytes(), data)
        with self.assertRaises(sv.StegoError):
            _ = p.text

    def test_empty_file(self):
        secret = self.root / "empty.txt"
        secret.write_bytes(b"")
        sv.encode_file(self.cover, secret, self.out, self.password)
        self.assertEqual(sv.extract_payload(self.out, self.password).data, b"")

    def test_wrong_password(self):
        self.embed()
        with self.assertRaises(sv.AuthenticationError):
            sv.extract_payload(self.out, "different password")

    def test_tampered_ciphertext(self):
        self.embed()
        self.mutate(sv.HEADER.size * 8 + 13)
        with self.assertRaises(sv.AuthenticationError):
            sv.extract_payload(self.out, self.password)

    def test_tampered_header_salt(self):
        self.embed()
        self.mutate(6 * 8)
        with self.assertRaises(sv.AuthenticationError):
            sv.extract_payload(self.out, self.password)

    def test_unknown_image(self):
        with self.assertRaises(sv.NoPayloadError):
            sv.extract_payload(self.cover, self.password)

    def test_unsupported_version(self):
        self.embed()
        self.mutate(4 * 8 + 7)
        with self.assertRaisesRegex(sv.StegoError, "version"):
            sv.extract_payload(self.out, self.password)

    def test_invalid_length(self):
        self.embed()
        image = np.array(Image.open(self.out))
        flat = image.reshape(-1)
        start = (sv.HEADER.size - 4) * 8
        flat[start:start + 32] |= np.uint8(1)
        Image.fromarray(image).save(self.out)
        with self.assertRaisesRegex(sv.StegoError, "length"):
            sv.extract_payload(self.out, self.password)

    def test_truncated_payload(self):
        self.embed("x" * 1800)
        with Image.open(self.out) as image:
            image.crop((0, 0, 90, 2)).save(self.out.with_name("cropped.png"))
        with self.assertRaisesRegex(sv.StegoError, "truncated"):
            sv.extract_payload(self.out.with_name("cropped.png"), self.password)

    def test_capacity_exact_fit(self):
        n = sv.inspect_image(self.cover).text_capacity
        result = self.embed("A" * n)
        self.assertEqual(result.embedded_bytes, result.raw_capacity)
        self.assertEqual(sv.extract_payload(self.out, self.password).data, b"A" * n)

    def test_capacity_too_large(self):
        n = sv.inspect_image(self.cover).text_capacity
        with self.assertRaisesRegex(sv.StegoError, "capacity"):
            self.embed("A" * (n + 1))
        self.assertFalse(self.out.exists())

    def test_filename_capacity(self):
        source = self.root / "payload.bin"
        capacity = sv.inspect_image(self.cover).file_capacity(source.name)
        source.write_bytes(b"X" * capacity)
        result = sv.encode_file(self.cover, source, self.out, self.password)
        self.assertEqual(result.embedded_bytes, result.raw_capacity)

    def test_tiny_image(self):
        tiny = self.root / "tiny.png"
        Image.new("RGB", (2, 2)).save(tiny)
        self.assertEqual(sv.inspect_image(tiny).text_capacity, 0)
        with self.assertRaises(sv.StegoError):
            sv.encode_text(tiny, "", self.out, self.password)
        with self.assertRaises(sv.NoPayloadError):
            sv.extract_payload(tiny, self.password)

    def test_png_only(self):
        with self.assertRaisesRegex(sv.StegoError, "PNG|png"):
            sv.encode_text(self.cover, "sample", self.root / "output.jpg", self.password)

    def test_source_never_overwritten(self):
        before = self.cover.read_bytes()
        with self.assertRaisesRegex(sv.StegoError, "overwrite"):
            sv.encode_text(self.cover, "sample", self.cover, self.password, overwrite=True)
        self.assertEqual(self.cover.read_bytes(), before)

    def test_file_source_never_overwritten(self):
        source = self.root / "secret.png"
        source.write_bytes(b"secret file contents")
        with self.assertRaisesRegex(sv.StegoError, "overwrite"):
            sv.encode_file(self.cover, source, source, self.password, overwrite=True)
        self.assertEqual(source.read_bytes(), b"secret file contents")

    def test_existing_output_protected(self):
        self.out.write_bytes(b"original")
        with self.assertRaisesRegex(sv.StegoError, "exists"):
            self.embed()
        self.assertEqual(self.out.read_bytes(), b"original")
        sv.encode_text(self.cover, "sample", self.out, self.password, overwrite=True)
        self.assertEqual(sv.extract_payload(self.out, self.password).text, "sample")

    def test_save_protects_carrier_and_existing_output(self):
        self.embed("test")
        p = sv.extract_payload(self.out, self.password)
        with self.assertRaises(sv.StegoError):
            sv.save_payload(p, self.out, overwrite=True, source_image=self.out)
        target = self.root / "recovered.txt"
        target.write_bytes(b"original")
        with self.assertRaises(sv.StegoError):
            sv.save_payload(p, target)
        self.assertEqual(target.read_bytes(), b"original")
        sv.save_payload(p, target, overwrite=True)
        self.assertEqual(target.read_bytes(), b"test")

    def test_alpha_preserved(self):
        alpha = np.arange(80 * 90, dtype=np.uint8).reshape((80, 90))
        Image.fromarray(np.dstack((self.rgb, alpha))).save(self.cover)
        self.embed()
        with Image.open(self.out) as image:
            self.assertEqual(image.mode, "RGBA")
            np.testing.assert_array_equal(np.array(image)[:, :, 3], alpha)
        self.assertEqual(sv.extract_payload(self.out, self.password).kind, "text")

    def test_grayscale_input(self):
        Image.new("L", (80, 90), 123).save(self.cover)
        self.embed("grayscale")
        self.assertEqual(sv.extract_payload(self.out, self.password).text, "grayscale")

    def test_jpeg_cover_png_output(self):
        jpeg = self.root / "photo.jpg"
        Image.fromarray(self.rgb).save(jpeg)
        sv.encode_text(jpeg, "JPEG input", self.out, self.password)
        self.assertEqual(sv.extract_payload(self.out, self.password).text, "JPEG input")

    def test_quality_metrics(self):
        result = self.embed()
        measured = sv.compare_images(self.cover, self.out)
        self.assertEqual(measured, result.quality)
        self.assertEqual(measured.max_difference, 1)
        self.assertGreater(measured.psnr, 40)
        self.assertAlmostEqual(measured.mse, measured.changed_channels / measured.total_channels)
        same = sv.compare_images(self.cover, self.cover)
        self.assertEqual(same.mse, 0)
        self.assertTrue(math.isinf(same.psnr))

    def test_comparison_mismatched_sizes(self):
        other = self.root / "other.png"
        Image.new("RGB", (50, 50)).save(other)
        with self.assertRaisesRegex(sv.StegoError, "dimensions"):
            sv.compare_images(self.cover, other)

    def test_random_salt_and_nonce(self):
        self.embed("same data")
        second = self.root / "second.png"
        sv.encode_text(self.cover, "same data", second, self.password)
        with Image.open(self.out) as a, Image.open(second) as b:
            self.assertNotEqual(a.tobytes(), b.tobytes())
        self.assertEqual(sv.extract_payload(second, self.password).text, "same data")

    def test_blank_password(self):
        with self.assertRaises(sv.StegoError):
            sv.encode_text(self.cover, "x", self.out, "")

    def test_unsafe_filename_rejected(self):
        for name in ("../bad.txt", "a/b", "CON.txt", "a\\b", "a:b", "bad.", "..", "a\x00b"):
            with self.subTest(name=name):
                with self.assertRaises(sv.StegoError):
                    sv._name_bytes(name)

    def test_malformed_image(self):
        self.cover.write_bytes(b"not an image")
        with self.assertRaises(sv.StegoError):
            sv.inspect_image(self.cover)

    def test_multiframe_rejected(self):
        gif = self.root / "animated.gif"
        a = Image.new("RGB", (100, 100), "red")
        b = Image.new("RGB", (100, 100), "blue")
        a.save(gif, save_all=True, append_images=[b], duration=100, loop=0)
        with self.assertRaisesRegex(sv.StegoError, "multi"):
            sv.inspect_image(gif)

    def test_pixel_limit(self):
        with patch.object(sv, "MAX_IMAGE_PIXELS", 10):
            with self.assertRaisesRegex(sv.StegoError, "pixel"):
                sv.inspect_image(self.cover)

    def test_file_size_limit(self):
        secret = self.root / "big.bin"
        secret.write_bytes(b"x" * 30)
        with patch.object(sv, "MAX_DATA_BYTES", 20):
            with self.assertRaisesRegex(sv.StegoError, "limit"):
                sv.encode_file(self.cover, secret, self.out, self.password)

    def test_failed_write_cleans_new_output(self):
        def fail(handle):
            handle.write(b"incomplete")
            raise OSError("simulated failure")
        with self.assertRaises(sv.StegoError):
            sv._write_output(self.out, fail)
        self.assertFalse(self.out.exists())

    def test_failed_replacement_keeps_old_output(self):
        self.out.write_bytes(b"old")
        def fail(handle):
            handle.write(b"incomplete")
            raise OSError("simulated failure")
        with self.assertRaises(sv.StegoError):
            sv._write_output(self.out, fail, overwrite=True)
        self.assertEqual(self.out.read_bytes(), b"old")

    def test_cli_info_and_version(self):
        program = Path(sv.__file__)
        result = subprocess.run([sys.executable, str(program), "info", str(self.cover)],
                                capture_output=True, text=True, check=True)
        self.assertIn("Raw capacity: 2,700 bytes", result.stdout)
        result = subprocess.run([sys.executable, str(program), "--version"],
                                capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.strip(), sv.VERSION)

    def test_cli_bad_input_nonzero(self):
        result = subprocess.run([sys.executable, str(Path(sv.__file__)), "info", "does-not-exist.png"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Error:", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
