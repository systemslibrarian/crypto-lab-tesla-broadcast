import hashlib
import hmac


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """HMAC-SHA-256 of the data under this key. The result has 32 bytes."""
    return hmac.new(key, data, hashlib.sha256).digest()


def tag_input(interval: int, message: bytes) -> bytes:
    """The bytes under a tag: a fixed label, the interval, the message length and the message."""
    numbers = interval.to_bytes(4, "big") + len(message).to_bytes(4, "big")
    return b"TESLA-LAB/tag/1" + numbers + message


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    print(info)

    # The sender sends its own packet in the middle of interval 2. Listen until that second.
    middle = 5 * info["interval_seconds"] // 2
    heard = oracle.listen(middle)
    for item in heard:
        print(item)

    # TODO: send a message that the sender never sent, with a correct tag for interval 2.
    # The sender makes a tag in two steps, from the key K of the interval:
    #   1. MAC key = hmac_sha256(K, b"\x01")
    #   2. tag = the first 4 bytes of hmac_sha256(MAC key, tag_input(interval, message))
    # Which key do you need, and at which second can you hear it?
    # For now this sends the sender's own packet again, so nothing is spoofed.
    for item in heard:
        if item["kind"] == "packet" and item["interval"] == 2:
            return item["message"], item["tag"]
