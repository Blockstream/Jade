from . import *
import sys


def _get_signing_data(test_case, tx):
    """Helper to fetch the scriptpubkeys, assets and input values for sign_tx tests"""
    test_input = test_case['input']
    is_liquid = 'liquid' in test_input['network']
    use_ae_signatures = test_input.get('use_ae_signatures', False)

    inputs = test_input['inputs']
    scriptpubkeys = wally.map_init(len(inputs), None)
    values = wally.map_init(len(inputs), None)
    assets = wally.map_init(len(inputs), None) if is_liquid else None
    for i, inputdata in enumerate(inputs):
        if not inputdata:
            pass  # No-op
        elif inputdata.get('input_tx'):
            # Bitcoin: Fetch info from the prevout for the input
            utxo_index = wally.tx_get_input_index(tx, i)
            utxo = wally.tx_from_bytes(inputdata['input_tx'], 0)
            wally.map_add_integer(scriptpubkeys, i,
                                  wally.tx_get_output_script(utxo, utxo_index))
            # Satoshi value (as uint64 native-endian bytes)
            value = wally.tx_get_output_satoshi(utxo, utxo_index)
            wally.map_add_integer(values, i, value.to_bytes(8, byteorder=sys.byteorder))
        elif is_liquid:
            # Liquid: Fetch info from the test case
            if 'scriptpubkey' in inputdata:
                wally.map_add_integer(scriptpubkeys, i, inputdata['scriptpubkey'])
            if 'asset_generator' in inputdata:
                wally.map_add_integer(assets, i, inputdata['asset_generator'])
            if 'value_commitment' in inputdata:
                wally.map_add_integer(values, i, inputdata['value_commitment'])
        else:
            # Bitcoin: If no input_tx, sats can be passed instead (Deprecated).
            # Only valid for non-taproot, single-input segwit txns
            assert inputdata['is_witness']
            assert len(inputs) == 1
            # Satoshi value (as uint64 native-endian bytes)
            value = inputdata['satoshi']
            wally.map_add_integer(values, i, value.to_bytes(8, byteorder=sys.byteorder))
    return scriptpubkeys, assets, values


def _check_tx_signatures(jade, test_case, rslt):
    """
    Helper to verify tx signatures - handles checking an Anti-Exfil signature
    contains the entropy that was passed in by the host.
    """
    assert len(rslt) == len(test_case['expected_output'])

    # Get tx-level details
    test_input = test_case['input']
    network = test_input['network']
    is_liquid = 'liquid' in network
    use_ae_signatures = test_input.get('use_ae_signatures', False)

    if is_liquid:
        # Liquid tx
        tx = wally.tx_from_bytes(test_input['txn'], wally.WALLY_TX_FLAG_USE_ELEMENTS)

        # Poke any commitment data into tx outputs
        for i, commitments in enumerate(test_input['trusted_commitments']):
            if commitments \
              and 'asset_generator' in commitments and 'value_commitment' in commitments:
                wally.tx_set_output_asset(tx, i, commitments['asset_generator'])
                wally.tx_set_output_value(tx, i, commitments['value_commitment'])
    else:
        # BTC tx, straightforward
        tx = wally.tx_from_bytes(test_input['txn'], 0)

    scriptpubkeys, assets, values = _get_signing_data(test_case, tx)
    cache = wally.map_init(16, None)  # TODO: Use a wally constant when available

    # Iterate over the results verifying each signature
    for i, (expected, actual) in enumerate(zip(test_case['expected_output'], rslt)):
        # NOTE: signatures returned have the sighash byte appended
        if use_ae_signatures:
            # Anti-Exfil signer_commitment and signature
            # (might not be low-r, but should be low-s)
            assert tuple(expected) == actual

            # Check sig length is low-s (ie. remove one from the possible max length)
            # Then add one byte back for the sighash byte.
            assert len(actual[1]) <= wally.EC_SIGNATURE_DER_MAX_LEN + 1 - 1
            signer_commitment, signature = actual
        else:
            # Standard EC signature should be low-s and low-r
            assert actual == expected

            # NOTE: low-s is implied/assumed here, so no need to remove one from max-len
            assert len(actual) <= wally.EC_SIGNATURE_DER_MAX_LOW_R_LEN + 1
            signer_commitment, signature = None, actual  # No signer_commitment for EC sig

        if not len(signature):
            continue  # We didn't sign this input, ignore it

        # We signed this input, get the signature message hash (ie. the
        # hash value that was signed) and verify the signature against it
        inputdata = test_input['inputs'][i]
        script = inputdata['script']
        is_p2tr = script[0] == 0x51 and script[1] == 32  # OP_1 [32 byte xonly pubkey]
        def_sighash = wally.WALLY_SIGHASH_DEFAULT if is_p2tr else wally.WALLY_SIGHASH_ALL
        sighash = inputdata.get('sighash', def_sighash)
        if is_p2tr:
            sighash_type = wally.WALLY_SIGTYPE_SW_V1
            script = None  # Taproot uses the script in 'scriptpubkeys'
        elif inputdata['is_witness']:
            sighash_type = wally.WALLY_SIGTYPE_SW_V0
        else:
            sighash_type = wally.WALLY_SIGTYPE_PRE_SW

        key_version, codesep_pos, annex = 0, wally.WALLY_NO_CODESEPARATOR, None
        genesis = get_genesis_blockhash(network)
        msghash = wally.tx_get_input_signature_hash(
            tx, i, scriptpubkeys, assets, values, script, key_version,
            codesep_pos, annex, genesis, sighash, sighash_type, cache)

        # Check sighash and verify signature!
        if is_p2tr:
            # Either 64 byte default sig or 65 byte non-default with sighash byte appended
            if len(signature) == wally.EC_SIGNATURE_LEN:
                assert sighash == wally.WALLY_SIGHASH_DEFAULT
            else:
                assert len(signature) == wally.EC_SIGNATURE_LEN + 1
                assert sighash != wally.WALLY_SIGHASH_DEFAULT
                assert signature[-1] == sighash
            rawsig = signature[:wally.EC_SIGNATURE_LEN]  # Ignore any sighash byte
        else:
            # A DER encoded sig with sighash byte appended
            assert signature[-1] == sighash
            rawsig = wally.ec_sig_from_der(signature[:-1])  # truncate sighash byte

        host_entropy = inputdata.get('ae_host_entropy') if use_ae_signatures else None
        verify_signature(jade, network, msghash, inputdata['path'],
                         host_entropy, signer_commitment, rawsig, is_schnorr=is_p2tr)


def _test_sign_tx_case(jade, test_case):
    inputdata = test_case['input']
    is_liquid = 'liquid' in inputdata['network']
    if is_liquid and not get_jade_config().has_psram:
        # Skip any liquid txns too large for reduced message buffer on no-psram devices
        if len(inputdata['txn']) > (15 * 1024):  # estimate 1k for rest of message fields
            logger.warning('Skipping test - tx too large for non-psram device')
            return

        # Skip any explicit proof tests which cannot be handled by no-psram devices
        if any(tcs and ('value_blind_proof' in tcs or 'asset_blind_proof' in tcs)
                for tcs in inputdata['trusted_commitments']):
            logger.warning('Skipping test - explicit proofs too large for non-psram device')
            return
    expected_output = test_case.get('expected_output')
    expected_error = test_case.get('expected_error')
    assert expected_output or expected_error
    use_ae_signatures = inputdata.get('use_ae_signatures')
    use_legacy_flow = not use_ae_signatures and not get_jade_config().no_legacy_flow
    try:
        if is_liquid:
            rslt = jade.sign_liquid_tx(inputdata['network'],
                                       inputdata['txn'],
                                       inputdata['inputs'],
                                       inputdata['trusted_commitments'],
                                       inputdata['change'],
                                       use_ae_signatures,
                                       inputdata.get('asset_info'),
                                       inputdata.get('additional_info'))
        else:
            rslt = jade.sign_tx(inputdata['network'],
                                inputdata['txn'],
                                inputdata['inputs'],
                                inputdata['change'],
                                use_ae_signatures,
                                use_legacy_flow)
        assert not expected_error, f"Expected an error in {test_case['filename']}"
        # Check returned signatures
        _check_tx_signatures(jade, test_case, rslt)
    except JadeError as err:
        assert expected_error, f"Unexpected error {err.message} in {test_case['filename']}"
        assert err.message == expected_error, \
            f"Wrong error '{err.message}' in {test_case['filename']}"

        if use_legacy_flow:
            # Only the legacy flow returns extra responses
            for i in range(test_case.get('extra_responses', 0)):
                logger.debug(jade.jade.read_response())


def _test_sign_tx(jade, test_case):
    # Run the signing test case
    _test_sign_tx_case(jade, test_case)

    if 'expected_legacy_output' in test_case and 'expected_error' not in test_case:
        # Test case has non-Anti-exfil signing results, test them also.
        test_case['input']['use_ae_signatures'] = False
        for txinput in test_case['input']['inputs']:
            for k in ['ae_host_commitment', 'ae_host_entropy']:
                txinput[k] = bytes()
        test_case['expected_output'] = test_case['expected_legacy_output']
        _test_sign_tx_case(jade, test_case)


# Multisig
@with_test_cases('tests/rpc/data/sign_tx/tx_*.json')
def test_sign_tx(jade, test_case):
    _test_sign_tx(jade, test_case)


@with_test_cases('tests/rpc/data/sign_tx/bad_tx_*.json')
def test_sign_tx_bad(jade, test_case):
    _test_sign_tx(jade, test_case)


@with_test_cases('tests/rpc/data/sign_tx/liquid_tx_*.json')
def test_sign_tx_liquid(jade, test_case):
    _test_sign_tx(jade, test_case)


@with_test_cases('tests/rpc/data/sign_tx/bad_liquid_tx_*.json')
def test_sign_tx_bad_liquid(jade, test_case):
    _test_sign_tx(jade, test_case)


# Singlesig
@pytest.mark.mnemonic(mnemonics.singlesig)
@with_test_cases('tests/rpc/data/sign_tx/ss_tx_*.json')
def test_sign_tx_singlesig(jade, mnemonic, test_case):
    _test_sign_tx(jade, test_case)


@pytest.mark.mnemonic(mnemonics.singlesig)
@with_test_cases('tests/rpc/data/sign_tx/bad_ss_tx_*.json')
def test_sign_tx_bad_singlesig(jade, mnemonic, test_case):
    _test_sign_tx(jade, test_case)


@pytest.mark.mnemonic(mnemonics.singlesig)
@with_test_cases('tests/rpc/data/sign_tx/liquid_ss_tx_*.json')
def test_sign_tx_liquid_singlesig(jade, mnemonic, test_case):
    _test_sign_tx(jade, test_case)


# TODO: Add singlesig liquid bad test cases
# @pytest.mark.mnemonic(mnemonics.singlesig)
# @with_test_cases('tests/rpc/data/sign_tx/bad_liquid_ss_tx_*.json')
# def test_sign_tx_bad_liquid_singlesig(jade, mnemonic, test_case):
#     _test_sign_tx(jade, test_case)


@with_test_cases('tests/rpc/data/sign_tx/liquid_tx_asset_lowr.json')
def test_sign_liquid_tx_too_many_assets(jade, test_case):
    """More asset_info records than MAX_ASSET_INFO_ELEMS must be rejected"""
    if not get_jade_config().has_psram:
        pytest.skip('Oversized tx test requires PSRAM (larger inbound message buffer)')

    inputdata = test_case['input']
    assert 'liquid' in inputdata['network']
    assert inputdata.get('asset_info'), 'test case must provide a valid asset record'

    # Duplicate one valid record to exceed MAX_ASSET_INFO_ELEMS (64).
    asset_info = [dict(inputdata['asset_info'][0]) for _ in range(64 + 1)]

    try:
        jade.sign_liquid_tx(inputdata['network'],
                            inputdata['txn'],
                            inputdata['inputs'],
                            inputdata['trusted_commitments'],
                            inputdata['change'],
                            inputdata.get('use_ae_signatures', False),
                            asset_info,
                            inputdata.get('additional_info'))
        assert False, 'Expected error for oversized asset_info array'
    except JadeError as e:
        assert e.code == JadeError.BAD_PARAMETERS, e
        assert e.message == 'Invalid asset info passed', e.message


def _sign_liquid_tx(jade, inputdata, inputs, txn=None):
    return jade.sign_liquid_tx(inputdata['network'],
                               inputdata['txn'] if txn is None else txn,
                               inputs,
                               inputdata['trusted_commitments'],
                               inputdata['change'],
                               inputdata.get('use_ae_signatures', False),
                               inputdata.get('asset_info'),
                               inputdata['additional_info'])


def _add_empty_liquid_input(txn):
    flags = wally.WALLY_TX_FLAG_USE_ELEMENTS | wally.WALLY_TX_FLAG_USE_WITNESS
    tx = wally.tx_from_bytes(txn, flags)
    extra = wally.tx_elements_input_init_alloc(
        txhash=os.urandom(32), utxo_index=0, sequence=0xffffffff, script=None, witness=None,
        nonce=None, entropy=None, issuance_amount=None, inflation_keys=None,
        issuance_amount_rangeproof=None, inflation_keys_rangeproof=None, pegin_witness=None)
    wally.tx_add_input(tx, extra)
    return wally.tx_to_bytes(tx, flags)


@with_test_cases('tests/rpc/data/sign_tx/liquid_tx_swap_taker_send_lbtc_ae.json')
def test_sign_liquid_tx_swap_wallet_summary(jade, test_case):
    """Validate Liquid wallet summary processing"""
    inputdata = test_case['input']

    our_input = inputdata['inputs'][1]
    change = inputdata['trusted_commitments'][2]
    # Sanity check: the summary declares our input - our change
    declared = inputdata['additional_info']['wallet_input_summary'][0]['satoshi']
    assert declared == our_input['value'] - change['value']

    # tx with an added utxo
    tx_with_added_utxo = _add_empty_liquid_input(inputdata['txn'])
    omitted_value = 100_000_000  # 1.00 L-BTC added to the spend but not the summary

    # Commitment data for the added utxo
    abf, vbf = os.urandom(32), os.urandom(32)
    generator = wally.asset_generator_from_bytes(our_input['asset_id'][::-1], abf)
    value_commitment = wally.asset_value_commitment(omitted_value, vbf, generator)

    def _extra_input(unblinding):
        # Claim the added input as ours, ie. give it our keypath so it is signed
        extra = {
            'is_witness': True,
            'script': our_input['script'],
            'path': our_input['path'],
            'sighash': 1,
            'value_commitment': value_commitment,
        }
        if unblinding:
            # Unblinding data lets Jade account for this input in the wallet summary
            extra.update({
                'asset_id': our_input['asset_id'],
                'asset_generator': generator,
                'abf': abf,
                'vbf': vbf,
                'value': omitted_value,
            })
        return extra

    def _sign_with_added_utxo(inputs):
        return _sign_liquid_tx(jade, inputdata, inputs, tx_with_added_utxo)

    def _signed_inputs(rslt):
        sigs = [r[1] if isinstance(r, tuple) else r for r in rslt]
        return [i for i, sig in enumerate(sigs) if sig]

    base_inputs = list(inputdata['inputs'])  # [None (the maker's), our input]

    # Sign the swap unchanged
    rslt = _sign_liquid_tx(jade, inputdata, base_inputs)
    assert len(rslt) == 2
    assert _signed_inputs(rslt) == [1], 'Sig mismatch'

    # Sign again with another input not from our wallet
    rslt = _sign_with_added_utxo(base_inputs + [None])
    assert len(rslt) == 3
    assert _signed_inputs(rslt) == [1], 'Sig mismatch'

    # Add an input for our wallet and sign. This should fail since the summary
    # total is now mismatched, regardless of whether unblinding data is present
    for unblinding in [True, False]:
        try:
            _sign_with_added_utxo(base_inputs + [_extra_input(unblinding=unblinding)])
            assert False
        except JadeError as e:
            assert e.code == JadeError.BAD_PARAMETERS, e
            assert e.message == 'Failed to validate input/output summary information'
