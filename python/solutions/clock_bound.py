import hashlib
import hmac


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def tag_input(interval: int, message: bytes) -> bytes:
    numbers = interval.to_bytes(4, "big") + len(message).to_bytes(4, "big")
    return b"TESLA-LAB/tag/1" + numbers + message


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()

    # The sender makes K2 public when interval 2 + d begins. Listen until exactly that second.
    # Our packet arrives at the second we listen to last, so this is the earliest useful moment.
    public_at = (2 + info["delay_intervals"]) * info["interval_seconds"]
    heard = oracle.listen(public_at)
    for item in heard:
        if item["kind"] == "key" and item["interval"] == 2:
            key_2 = item["key"]

    # Everyone knows K2 now, so we can make a tag in the same way as the sender.
    message = b"FAKE: reroute the broadcast"
    mac_key = hmac_sha256(key_2, b"\x01")
    tag = hmac_sha256(mac_key, tag_input(2, message))[:4]

    # The receiver with the small bound believes that K2 is still secret, so it accepts.
    # The receiver with the correct bound knows that K2 may be public, so it rejects.
    return message, tag
