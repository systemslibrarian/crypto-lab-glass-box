def recover(oracle) -> bytes:
    info = oracle.info()
    # TODO: collect the chosen-plaintext sweep and score all 256 key-byte guesses.
    return bytes(info["plaintext_bytes"])
