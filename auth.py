import re
import secrets
import time

import cv2
import numpy as np
import sounddevice as sd
import whisper
from resemblyzer import VoiceEncoder

from enrollment_store import EnrollmentStoreError, load_enrollment


SAMPLE_RATE = 16000
FACE_THRESHOLD = 0.82
VOICE_THRESHOLD = 0.75
MAX_FACE_FRAMES = 160
CHALLENGE_WORDS = (
    "quantum",
    "vault",
    "shield",
    "purple",
    "ember",
    "silver",
    "matrix",
    "signal",
    "cipher",
    "anchor",
)
DIGIT_WORDS = {
    "0": "zero",
    "1": "one",
    "2": "two",
    "3": "three",
    "4": "four",
    "5": "five",
    "6": "six",
    "7": "seven",
    "8": "eight",
    "9": "nine",
}


def cosine_similarity(left: np.ndarray, right: np.ndarray) -> float:
    denominator = np.linalg.norm(left) * np.linalg.norm(right)
    if denominator == 0:
        return 0.0
    return float(np.dot(left, right) / denominator)


def generate_voice_challenge() -> tuple[str, list[str], str]:
    words = [secrets.choice(CHALLENGE_WORDS) for _ in range(4)]
    code = f"{secrets.randbelow(9000) + 1000}"
    return " ".join(words + [code]), words, code


def normalize_text(text: str) -> str:
    return re.sub(r"[^a-z0-9 ]+", " ", text.lower())


def challenge_matches(spoken: str, required_words: list[str], code: str) -> bool:
    normalized = normalize_text(spoken)
    tokens = set(normalized.split())
    words_match = all(word in tokens for word in required_words)
    compact = normalized.replace(" ", "")
    code_as_words = [DIGIT_WORDS[digit] for digit in code]
    code_matches = code in compact or all(word in tokens for word in code_as_words)
    return words_match and code_matches


def verify_face_with_liveness(enrolled_face: np.ndarray) -> bool:
    print("\nFace check: blink once and make a small head nod.")
    face_cascade = cv2.CascadeClassifier(
        cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
    )
    eye_cascade = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_eye.xml")
    cap = cv2.VideoCapture(0)

    face_match = False
    eyes_seen = False
    blink_seen = False
    centers_y: list[float] = []
    last_eye_count = 0

    try:
        for _ in range(MAX_FACE_FRAMES):
            ret, frame = cap.read()
            if not ret:
                break

            gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
            faces = face_cascade.detectMultiScale(gray, 1.1, 5)
            if len(faces) > 0:
                x, y, w, h = faces[0]
                centers_y.append(y + (h / 2))
                face_crop = cv2.resize(frame[y : y + h, x : x + w], (160, 160))
                current = face_crop.flatten().astype(np.float32) / 255.0
                if cosine_similarity(current, enrolled_face) > FACE_THRESHOLD:
                    face_match = True

                face_gray = gray[y : y + h, x : x + w]
                eyes = eye_cascade.detectMultiScale(face_gray, 1.1, 5)
                eye_count = len(eyes)
                if eye_count >= 1:
                    eyes_seen = True
                if eyes_seen and last_eye_count >= 1 and eye_count == 0:
                    blink_seen = True
                last_eye_count = eye_count

                cv2.rectangle(frame, (x, y), (x + w, y + h), (0, 255, 0), 2)

            cv2.imshow("MegaVault Face Liveness", frame)
            if cv2.waitKey(1) & 0xFF == ord("q"):
                break

            head_motion = len(centers_y) > 5 and (max(centers_y) - min(centers_y)) > 18
            if face_match and blink_seen and head_motion:
                print("Face and liveness OK.")
                return True
    finally:
        cap.release()
        cv2.destroyAllWindows()

    print("Face/liveness failed.")
    return False


def verify_voice_challenge(enrolled_voice: np.ndarray) -> bool:
    phrase, required_words, code = generate_voice_challenge()
    print("\nVoice check: say exactly this one-time challenge:")
    print(f"'{phrase}'")
    print("Recording 6 seconds...")

    audio = sd.rec(int(6 * SAMPLE_RATE), samplerate=SAMPLE_RATE, channels=1, dtype="float32")
    sd.wait()

    encoder = VoiceEncoder()
    current_voice = encoder.embed_utterance(audio.flatten())
    voice_sim = cosine_similarity(current_voice, enrolled_voice)

    stt_model = whisper.load_model("tiny.en")
    result = stt_model.transcribe(audio.flatten(), language="en")
    spoken = result["text"].strip().lower()
    print(f"You said: '{spoken}'")
    print(f"Voice similarity: {voice_sim:.3f}")

    if voice_sim <= VOICE_THRESHOLD:
        print("Voice biometric failed.")
        return False
    if not challenge_matches(spoken, required_words, code):
        print("Voice challenge failed.")
        return False
    return True


def authenticate() -> bool:
    print("=== MegaVault Authentication ===")
    try:
        data = load_enrollment()
    except EnrollmentStoreError as exc:
        print(f"Enrollment error: {exc}")
        return False

    enrolled_face = np.array(data["face_data"], dtype=np.float32)
    enrolled_voice = np.array(data["voice_embedding"], dtype=np.float32)
    started_at = time.time()

    if not verify_face_with_liveness(enrolled_face):
        return False
    if not verify_voice_challenge(enrolled_voice):
        return False

    print(f"\nUnlock successful in {time.time() - started_at:.1f}s.")
    return True


def main() -> None:
    raise SystemExit(0 if authenticate() else 1)


if __name__ == "__main__":
    main()
