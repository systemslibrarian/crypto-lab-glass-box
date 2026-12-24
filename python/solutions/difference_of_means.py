def _selected_bit(trace: bytes, byte_index: int) -> int:
    # The two trace bytes hold 16 bits; bit i belongs to key byte i.
    return (trace[byte_index // 8] >> (byte_index % 8)) & 1


def recover(oracle) -> bytes:
    info = oracle.info()

    # Plaintext number v has the byte v in all 16 positions. So 256 traces show
    # every key byte's table with every possible input byte, once each.
    traces = [
        oracle.trace(bytes([value]) * info["plaintext_bytes"])
        for value in range(info["trace_budget"])
    ]

    recovered = bytearray(info["plaintext_bytes"])
    for byte_index, prediction_bit in enumerate(info["prediction_bits"]):
        observed = [_selected_bit(trace, byte_index) for trace in traces]
        best_guess = 0
        best_score = -1.0
        for guess in range(256):
            # Split the 256 plaintext bytes into two groups by the predicted bit
            # of S(plaintext XOR guess). For the right guess this split matches
            # a value the program really computes, so the observed bit has a
            # different average in the two groups. For a wrong guess the split
            # is almost random and the two averages are closer.
            zero_sum = one_sum = zero_count = one_count = 0
            for plaintext in range(256):
                predicted = (info["sbox"][plaintext ^ guess] >> prediction_bit) & 1
                if predicted:
                    one_sum += observed[plaintext]
                    one_count += 1
                else:
                    zero_sum += observed[plaintext]
                    zero_count += 1
            # abs(): the encodings can turn the predicted bit upside down.
            score = abs(one_sum / one_count - zero_sum / zero_count)
            if score > best_score:
                best_guess = guess
                best_score = score
        recovered[byte_index] = best_guess
    return bytes(recovered)
