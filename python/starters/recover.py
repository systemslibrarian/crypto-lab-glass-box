def recover(oracle) -> bytes:
    # info() is free, but you may call it only once. It returns a dict:
    #   info["trace_budget"]     256: how many times you may call oracle.trace
    #   info["prediction_bits"]  16 bytes: for key byte i, which bit (0 to 7) of
    #                            the S-box output to predict
    #   info["sbox"]             the AES S-box as 256 bytes: info["sbox"][x] is S(x)
    #   info["sample_indices"]   which bits of the full trace the game keeps (you
    #                            do not need these numbers for the attack)
    info = oracle.info()
    print("S-box bits to predict:", list(info["prediction_bits"]))

    # oracle.trace(plaintext) takes exactly 16 bytes and returns 2 bytes = 16 bits.
    # Bit i belongs to key byte i: (trace[i // 8] >> (i % 8)) & 1.
    # This example uses 1 of your 256 calls: delete these two lines when you write
    # your own calls.
    trace = oracle.trace(bytes(16))
    print("trace of 16 zero bytes:", trace.hex())

    # TODO: choose up to 256 plaintexts, collect their traces, and find each key
    # byte from its bits. Return the 16 key bytes in order, as bytes.
    return bytes(16)
