import secrets
import time

import cv2
import numpy as np
import sounddevice as sd
from resemblyzer import VoiceEncoder

from enrollment_store import ENROLLMENT_FILE, save_enrollment


SAMPLE_RATE = 16000
CHALLENGE_WORDS = (
    "quantum",
    "vault",
    "shield",
    "purple",
    "ember",
    "silver",
    "matrix",
    "signal",
)


def capture_face() -> np.ndarray | None:
    face_cascade = cv2.CascadeClassifier(
        cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
    )
    print("\nStep 1: Face - Look at camera, press 's' when green box appears.")

    cap = cv2.VideoCapture(0)
    face_data = None
    while True:
        ret, frame = cap.read()
        if not ret:
            break
        gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
        faces = face_cascade.detectMultiScale(gray, 1.1, 5)
        for (x, y, w, h) in faces:
            cv2.rectangle(frame, (x, y), (x + w, y + h), (0, 255, 0), 2)
        cv2.imshow("Face - Press S", frame)

        key = cv2.waitKey(1) & 0xFF
        if key == ord("s") and len(faces) > 0:
            x, y, w, h = faces[0]
            face_crop = cv2.resize(frame[y : y + h, x : x + w], (160, 160))
            face_data = face_crop.flatten().astype(np.float32) / 255.0
            print("Face captured.")
            break
        if key == ord("q"):
            break

    cap.release()
    cv2.destroyAllWindows()
    return face_data


def enrollment_phrase() -> str:
    words = [secrets.choice(CHALLENGE_WORDS) for _ in range(4)]
    return " ".join(words + [str(secrets.randbelow(9000) + 1000)])


def capture_voice() -> np.ndarray:
    phrase = enrollment_phrase()
    print("\nStep 2: Voice biometric sample")
    print(f"Speak this one-time enrollment phrase clearly: '{phrase}'")
    print("Recording for 6 seconds...")

    encoder = VoiceEncoder()
    audio = sd.rec(int(6 * SAMPLE_RATE), samplerate=SAMPLE_RATE, channels=1, dtype="float32")
    sd.wait()
    return encoder.embed_utterance(audio.flatten())


def main() -> None:
    print("=== MegaVault Secure Enrollment ===")
    face_data = capture_face()
    if face_data is None:
        raise SystemExit("Face enrollment failed. Try again.")

    voice_embedding = capture_voice()
    save_enrollment(
        {
            "format_version": 1,
            "created_at": int(time.time()),
            "face_data": face_data.tolist(),
            "voice_embedding": voice_embedding.tolist(),
        }
    )

    print(f"\nEnrollment complete: {ENROLLMENT_FILE.name}")
    print("No passphrase or pickle file was written.")
    print("You can now test authentication with: python auth.py")


if __name__ == "__main__":
    main()
