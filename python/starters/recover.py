def recover(oracle) -> bytes:
    model = oracle.info(None)
    plaintext = model["plaintext"]
    first_pair = oracle.fault(0)
    # TODO: collect two pairs for every column, solve the last-round
    # inverse-S-box equations, and reverse the AES-128 key schedule.
    _ = plaintext, first_pair
    return bytes(16)
