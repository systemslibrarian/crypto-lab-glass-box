def _selected_bit(trace: bytes, byte_index: int) -> int:
    return (trace[byte_index // 8] >> (byte_index % 8)) & 1


def recover(oracle) -> bytes:
    info = oracle.info()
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
            zero_sum = one_sum = zero_count = one_count = 0
            for plaintext in range(256):
                predicted = (info["sbox"][plaintext ^ guess] >> prediction_bit) & 1
                if predicted:
                    one_sum += observed[plaintext]
                    one_count += 1
                else:
                    zero_sum += observed[plaintext]
                    zero_count += 1
            score = abs(one_sum / one_count - zero_sum / zero_count)
            if score > best_score:
                best_guess = guess
                best_score = score
        recovered[byte_index] = best_guess
    return bytes(recovered)
