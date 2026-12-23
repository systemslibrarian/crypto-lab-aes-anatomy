def recover(oracle) -> bytes:
    model = oracle.info(None)
    # model is a dict: plaintext (16 bytes), fault_round, fault_stage, row, columns
    pair = oracle.fault(0)
    # pair is a dict: column, row, correct (16 bytes), faulty (16 bytes)
    print(pair["correct"].hex(), pair["faulty"].hex())
    # TODO: call oracle.fault(column) exactly twice for every column 0 to 3,
    # find the four round-10 key bytes of each column from its two pairs,
    # then run the AES-128 key schedule backwards to get the 16-byte key.
    return bytes(16)
