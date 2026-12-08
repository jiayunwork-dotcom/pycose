import json
import threading
from binascii import hexlify, unhexlify
from os.path import join

import cbor2
import pytest

from pycose.algorithms import Es256
from pycose.keys import EC2Key
from pycose.messages.signmessage import SignMessage
from pycose.messages.signer import CoseSignature
from pycose.exceptions import CoseException
from tests.conftest import _setup_signers, p_tests, type_conv


@pytest.fixture
def sign_pass_02():
    """ Loads the tests/vectors/sign/sign-pass-02.json fixture. """
    with open(join(p_tests, "sign", "sign-pass-02.json")) as f:
        return json.load(f, object_hook=type_conv)


def _sign_pass_02_signer(test_vector):
    return _setup_signers(test_vector["input"]["signers"])[0]


def _sign_pass_02_key(test_vector):
    return test_vector["input"]["signers"][0]["signing_key"]


def test_sign_encoding(test_sign):
    test_input = test_sign['input']
    test_output = test_sign['output']

    signers = _setup_signers(test_input['signers'])

    msg = SignMessage(
        phdr=test_input['protected'],
        uhdr=test_input['unprotected'],
        payload=test_input['plaintext'],
        signers=signers)

    assert msg.phdr == test_input['protected']
    assert msg.uhdr == test_input['unprotected']

    for s, s_output in zip(msg.signers, test_output['signers']):
        assert hexlify(s._create_sig_structure()) == hexlify(s_output['structure'])
        if 'signature' in s_output:
            assert s.compute_signature() == s_output['signature']

    # remove signature for probabilistic behavior
    do_tag = test_sign['cbor_tag']
    msg_dec = cbor2.loads(msg.encode(tag=do_tag))
    test_dec = test_output['result']
    if 'signature' not in s_output:
        msg = msg_dec.value if do_tag else msg_dec
        for signer in msg[3]:
            signer[2] = b''

        msg = test_dec.value if do_tag else test_dec
        for signer in msg[3]:
            signer[2] = b''
    assert msg_dec == test_dec


def test_sign_decoding(test_sign):
    if not test_sign['cbor_tag']:
        pytest.skip("Missing CBOR tag")

    test_input = test_sign['input']
    test_output = test_sign['output']

    msg = SignMessage.decode(cbor2.dumps(test_output['result']))

    for s, s_input, s_output in zip(msg.signers, test_input['signers'], test_output['signers']):
        s.external_aad = unhexlify(s_input['external_aad'])
        s.key = s_input['signing_key']
        assert hexlify(s._create_sig_structure()) == hexlify(s_output['structure'])
        assert s.verify_signature()


def test_detached_payload():
    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})

    payload = "signed message".encode('utf-8')

    signer = CoseSignature(phdr={'ALG': 'ES256'})
    signer.key = ec2_key

    msg = SignMessage(phdr={}, signers=[signer])

    encoded = msg.encode(detached_payload=payload)

    msg = SignMessage.decode(encoded)

    assert msg.payload is None

    signer = msg.signers[0]
    signer.key = ec2_key

    assert signer.verify_signature(detached_payload=payload)


def test_fail_on_missing_payload_signing():
    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})

    signer = CoseSignature(phdr={'ALG': 'ES256'})
    signer.key = ec2_key

    msg = SignMessage(phdr={}, signers=[signer])

    with pytest.raises(CoseException, match="Missing payload"):
        msg.encode()


def test_fail_on_missing_payload_verification():
    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})

    payload = "signed message".encode('utf-8')

    signer = CoseSignature(phdr={'ALG': 'ES256'})
    signer.key = ec2_key

    msg = SignMessage(phdr={}, signers=[signer])

    encoded = msg.encode(detached_payload=payload)

    msg = SignMessage.decode(encoded)

    signer = msg.signers[0]
    signer.key = ec2_key

    with pytest.raises(CoseException, match="Missing payload"):
        signer.verify_signature()


# ---------------------------------------------------------------------------
# signer ownership and signer-list replacement
# ---------------------------------------------------------------------------

def test_default_signers_is_empty_list(sign_pass_02):
    payload = sign_pass_02["input"]["plaintext"]

    assert SignMessage(payload=payload).signers == []
    assert SignMessage(payload=payload, signers=None).signers == []


def test_constructing_a_message_attaches_its_signers(sign_pass_02):
    payload = sign_pass_02["input"]["plaintext"]
    signer = _sign_pass_02_signer(sign_pass_02)

    msg = SignMessage(payload=payload, signers=[signer])

    assert msg.signers == [signer]
    assert signer._parent is msg


def test_same_signer_object_cannot_belong_to_two_messages(sign_pass_02):
    payload = sign_pass_02["input"]["plaintext"]
    signer = _sign_pass_02_signer(sign_pass_02)

    msg = SignMessage(payload=payload, signers=[signer])
    other = SignMessage(payload=payload)

    with pytest.raises(CoseException):
        other.signers = [signer]

    # the rejected assignment changes neither side
    assert other.signers == []
    assert msg.signers == [signer]
    assert signer._parent is msg


def test_same_signer_object_cannot_appear_twice(sign_pass_02):
    payload = sign_pass_02["input"]["plaintext"]
    signer = _sign_pass_02_signer(sign_pass_02)
    msg = SignMessage(payload=payload, signers=[signer])

    with pytest.raises(CoseException):
        msg.signers = [signer, signer]

    assert msg.signers == [signer]
    assert signer._parent is msg


def test_two_equal_but_distinct_signers_coexist(sign_pass_02):
    payload = sign_pass_02["input"]["plaintext"]
    first = _sign_pass_02_signer(sign_pass_02)
    second = _sign_pass_02_signer(sign_pass_02)

    assert first is not second

    msg = SignMessage(payload=payload, signers=[first, second])

    assert msg.signers == [first, second]
    assert first._parent is msg and second._parent is msg


def test_invalid_signer_arguments_raise_and_keep_state(sign_pass_02):
    payload = sign_pass_02["input"]["plaintext"]
    signer = _sign_pass_02_signer(sign_pass_02)
    msg = SignMessage(payload=payload, signers=[signer])
    original = list(msg.signers)
    loose = _sign_pass_02_signer(sign_pass_02)

    with pytest.raises(CoseException):
        SignMessage(payload=payload, signers=(signer,))
    with pytest.raises(CoseException):
        msg.signers = (signer,)
    with pytest.raises(CoseException):
        msg.signers = [object()]
    with pytest.raises(CoseException):
        msg.signers = [loose, object()]

    # nothing moved: the message list and every ownership stay untouched
    assert msg.signers == original
    assert signer._parent is msg
    assert loose._parent is None


def test_replacing_signers_detaches_removed_signers(sign_pass_02):
    payload = sign_pass_02["input"]["plaintext"]
    first = _sign_pass_02_signer(sign_pass_02)
    second = _sign_pass_02_signer(sign_pass_02)
    msg = SignMessage(payload=payload, signers=[first, second])

    msg.signers = [second]

    assert msg.signers == [second]
    assert second._parent is msg
    assert first._parent is None

    # the detached signer can now be handed to another message
    other = SignMessage(payload=payload, signers=[first])
    assert other.signers == [first]
    assert first._parent is other


def test_signer_assignment_replaces_the_whole_list_in_order(sign_pass_02):
    payload = sign_pass_02["input"]["plaintext"]
    first = _sign_pass_02_signer(sign_pass_02)
    second = _sign_pass_02_signer(sign_pass_02)
    third = _sign_pass_02_signer(sign_pass_02)
    msg = SignMessage(payload=payload, signers=[first, second])

    msg.signers = [third, first]

    assert msg.signers == [third, first]
    assert second._parent is None
    assert [s._parent for s in (third, first)] == [msg, msg]


def test_mutating_input_or_returned_list_does_not_touch_message(sign_pass_02):
    payload = sign_pass_02["input"]["plaintext"]
    first = _sign_pass_02_signer(sign_pass_02)
    second = _sign_pass_02_signer(sign_pass_02)

    supplied = [first]
    msg = SignMessage(payload=payload, signers=supplied)
    supplied.append(second)
    supplied.clear()
    assert msg.signers == [first]

    returned = msg.signers
    returned.append(second)
    returned.reverse()
    assert msg.signers == [first]


def test_detached_signer_cannot_sign_or_verify(sign_pass_02):
    signer = _sign_pass_02_signer(sign_pass_02)

    assert signer._parent is None
    with pytest.raises(CoseException):
        signer.compute_signature()
    with pytest.raises(CoseException):
        signer.verify_signature()


def test_detached_signer_works_again_after_reattachment(sign_pass_02):
    payload = sign_pass_02["input"]["plaintext"]
    signer = _sign_pass_02_signer(sign_pass_02)
    msg = SignMessage(payload=payload, signers=[signer])

    msg.signers = []
    assert signer._parent is None
    with pytest.raises(CoseException):
        signer.compute_signature()

    msg.signers = [signer]
    assert signer._parent is msg
    assert signer.compute_signature() == sign_pass_02["output"]["signers"][0]["signature"]


def test_decoded_signers_are_owned_by_decoded_message(sign_pass_02):
    key = _sign_pass_02_key(sign_pass_02)
    signer = _sign_pass_02_signer(sign_pass_02)
    payload = sign_pass_02["input"]["plaintext"]
    encoded = SignMessage(payload=payload, signers=[signer]).encode()

    decoded = SignMessage.decode(encoded)

    assert len(decoded.signers) == 1
    decoded_signer = decoded.signers[0]
    assert decoded_signer._parent is decoded

    other = SignMessage(payload=payload)
    with pytest.raises(CoseException):
        other.signers = [decoded_signer]
    assert other.signers == []

    decoded_signer.external_aad = unhexlify(sign_pass_02["input"]["signers"][0]["external_aad"])
    decoded_signer.key = key
    assert decoded_signer.verify_signature()


def test_replace_signer_list_then_encode_and_decode(sign_pass_02):
    key = _sign_pass_02_key(sign_pass_02)
    payload = sign_pass_02["input"]["plaintext"]
    external_aad = unhexlify(sign_pass_02["input"]["signers"][0]["external_aad"])
    first = _sign_pass_02_signer(sign_pass_02)
    second = _sign_pass_02_signer(sign_pass_02)

    msg = SignMessage(payload=payload, signers=[first])
    msg.signers = [second]
    assert first._parent is None and second._parent is msg

    decoded = SignMessage.decode(msg.encode())
    assert len(decoded.signers) == 1
    decoded.signers[0].external_aad = external_aad
    decoded.signers[0].key = key
    assert decoded.signers[0].verify_signature()

    # the displaced signer remains usable on its new message
    other = SignMessage(payload=payload, signers=[first])
    other_decoded = SignMessage.decode(other.encode())
    other_decoded.signers[0].external_aad = external_aad
    other_decoded.signers[0].key = key
    assert other_decoded.signers[0].verify_signature()


def test_concurrent_list_replacements_leave_a_consistent_ownership(sign_pass_02):
    payload = sign_pass_02["input"]["plaintext"]
    messages = [SignMessage(payload=payload) for _ in range(4)]
    signers = [_sign_pass_02_signer(sign_pass_02) for _ in range(8)]
    messages[0].signers = signers

    # a full transfer is a detach plus an attach; serialize it so the outcome is
    # always equivalent to some serial ordering of whole-list replacements
    transfer_lock = threading.Lock()

    def churn(index):
        for _ in range(200):
            with transfer_lock:
                destination = messages[index % len(messages)]
                movable = [s for s in signers if s._parent is not None and s._parent is not destination]
                if not movable:
                    continue
                signer = movable[0]
                source = signer._parent
                source.signers = [s for s in source.signers if s is not signer]
                destination.signers = destination.signers + [signer]

    threads = [threading.Thread(target=churn, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
        assert not thread.is_alive()

    # every signer has exactly one owner and appears exactly once, on that owner
    owners = [s._parent for s in signers]
    assert all(owner is not None for owner in owners)
    listed = []
    for message in messages:
        for signer in message.signers:
            assert signer._parent is message
            listed.append(signer)
    assert len(listed) == len(signers)
    assert {id(s) for s in listed} == {id(s) for s in signers}


def test_encode_keeps_roster_when_an_unsigned_signer_moves_concurrently(sign_pass_02):
    """
    While the first signature is paused inside Es256.sign, another thread moves
    the not-yet-signed second signer to a different message. The encode must
    still produce the complete original roster, with every signature verifiable
    against the encoded message.
    """
    key = _sign_pass_02_key(sign_pass_02)
    payload = sign_pass_02["input"]["plaintext"]
    first = _sign_pass_02_signer(sign_pass_02)
    second = _sign_pass_02_signer(sign_pass_02)
    msg = SignMessage(payload=payload, signers=[first, second])
    other = SignMessage(payload=payload)

    original_sign = Es256.sign
    first_signature_paused = threading.Event()
    release_first_signature = threading.Event()
    call_count = {"n": 0}
    count_lock = threading.Lock()

    def pausing_sign(cls, key=None, data=None):
        with count_lock:
            call_count["n"] += 1
            is_first = call_count["n"] == 1
        if is_first:
            first_signature_paused.set()
            release_first_signature.wait(5)
        return original_sign(key, data)

    Es256.sign = classmethod(pausing_sign)
    try:
        result = {}

        def encode():
            result["encoded"] = msg.encode()

        encoder = threading.Thread(target=encode)
        encoder.start()
        assert first_signature_paused.wait(10)
        assert call_count["n"] == 1

        # the caller only changes signer lists: move the unsigned second signer
        msg.signers = [first]
        other.signers = [second]
        assert first._parent is msg and second._parent is other

        release_first_signature.set()
        encoder.join(10)
        assert not encoder.is_alive()
    finally:
        Es256.sign = original_sign

    assert call_count["n"] == 2
    decoded = SignMessage.decode(result["encoded"])
    assert len(decoded.signers) == 2
    external_aad = unhexlify(sign_pass_02["input"]["signers"][0]["external_aad"])
    for decoded_signer in decoded.signers:
        decoded_signer.external_aad = external_aad
        decoded_signer.key = key
        assert decoded_signer.verify_signature()

    # the live lists keep the concurrent replacement after the encode
    assert msg.signers == [first]
    assert other.signers == [second]
    assert second._parent is other
