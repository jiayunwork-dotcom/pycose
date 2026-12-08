import threading

import pytest

from pycose.algorithms import A128GCM, A256GCM, A128KW, A192KW, A256KW, Direct
from pycose.exceptions import CoseException
from pycose.headers import Algorithm, KID, IV
from pycose.keys.keyops import EncryptOp, DecryptOp, WrapOp, UnwrapOp
from pycose.keys.keyparam import KpAlg, KpKeyOps
from pycose.keys.symmetric import SymmetricKey
from pycose.messages.encmessage import EncMessage, RecipientView
from pycose.messages.recipient import KeyWrap, DirectEncryption

CONTENT = b'forwarded archive contents'
AAD = b'archive-aad'
NONCE = b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c'


def _kw(alg, kid=None, key=None, recipients=None):
    uhdr = {Algorithm: alg}
    if kid is not None:
        uhdr[KID] = kid
    return KeyWrap(uhdr=uhdr, key=key, recipients=recipients)


def _leaf_kek(alg, key_ops=(WrapOp, UnwrapOp)):
    return SymmetricKey.generate_key(alg.get_key_length(), {KpAlg: alg, KpKeyOps: list(key_ops)})


@pytest.fixture(scope='module')
def leaf_keys():
    return {
        b'alpha': _leaf_kek(A128KW),
        b'gamma': _leaf_kek(A256KW),
        b'delta': _leaf_kek(A128KW),
        b'zeta': _leaf_kek(A192KW),
    }


@pytest.fixture()
def archive(leaf_keys):
    """
    A decoded COSE_Encrypt message with nested key-wrap recipients:

    recipients[0]: A128KW, kid=b'alpha'                            (leaf)
    recipients[1]: A192KW, kid=b'beta'
        [0]: A256KW, kid=b'gamma'                                  (leaf)
        [1]: A128KW, no kid                                        (leaf)
    recipients[2]: A256KW, kid=b'alpha'  (duplicate KID)
        [0]: A128KW, kid=b'epsilon'
            [0]: A192KW, kid=b'alpha' (duplicate KID)              (leaf)
    """
    msg = EncMessage(phdr={Algorithm: A128GCM},
                     uhdr={IV: NONCE},
                     payload=CONTENT,
                     external_aad=AAD,
                     recipients=[
                         _kw(A128KW, b'alpha', leaf_keys[b'alpha']),
                         _kw(A192KW, b'beta', recipients=[
                             _kw(A256KW, b'gamma', leaf_keys[b'gamma']),
                             _kw(A128KW, None, leaf_keys[b'delta'])]),
                         _kw(A256KW, b'alpha', recipients=[
                             _kw(A128KW, b'epsilon', recipients=[
                                 _kw(A192KW, b'alpha', leaf_keys[b'zeta'])])])])

    decoded = EncMessage.decode(msg.encode())
    # the external AAD is authenticated but not transported
    decoded.external_aad = AAD
    return decoded


def test_decoded_recipient_order_is_preserved(archive):
    assert [r.get_attr(KID) for r in archive.recipients] == [b'alpha', b'beta', b'alpha']
    assert [r.get_attr(KID) for r in archive.recipients[1].recipients] == [b'gamma', None]
    assert [r.get_attr(KID) for r in archive.recipients[2].recipients] == [b'epsilon']
    assert [r.get_attr(KID) for r in archive.recipients[2].recipients[0].recipients] == [b'alpha']


@pytest.mark.parametrize("bad_path", [
    (),             # empty tuple
    [],             # not a tuple
    [0],            # not a tuple
    0,              # not a tuple
    "0",            # not a tuple
    None,           # not a tuple
    (True,),        # booleans are not valid indices
    (False,),       # booleans are not valid indices
    (0, True),      # booleans are not valid indices
    (-1,),          # negative index
    (0, -2),        # negative index
    (1.0,),         # not an integer
    ("0",),         # not an integer
    (None,),        # not an integer
])
def test_bind_recipient_rejects_malformed_path(archive, bad_path):
    with pytest.raises(ValueError):
        archive.bind_recipient(bad_path)


@pytest.mark.parametrize("path", [
    (3,),           # no such top-level recipient
    (1, 2),         # no such nested recipient
    (0, 0),         # recipients[0] is a leaf: no deeper layer
    (2, 0, 0, 0),   # path continues below the leaf
])
def test_bind_recipient_rejects_unknown_path(archive, path):
    with pytest.raises(CoseException):
        archive.bind_recipient(path)


@pytest.mark.parametrize("path", [
    (1,),           # ends at a recipient that still has recipients
    (2,),
    (2, 0),
])
def test_bind_recipient_requires_leaf(archive, path):
    with pytest.raises(CoseException):
        archive.bind_recipient(path)


def test_bind_recipient_rejects_unsupported_content_algorithm(leaf_keys):
    msg = EncMessage(phdr={Algorithm: A256GCM},
                     uhdr={IV: NONCE},
                     payload=CONTENT,
                     recipients=[_kw(A128KW, b'alpha', leaf_keys[b'alpha'])])
    decoded = EncMessage.decode(msg.encode())

    with pytest.raises(CoseException):
        decoded.bind_recipient((0,))


def test_bind_recipient_rejects_unsupported_recipient_algorithm():
    # direct encryption recipient (alg Direct) cannot be bound
    msg = EncMessage(phdr={Algorithm: A128GCM},
                     uhdr={IV: NONCE},
                     payload=CONTENT,
                     recipients=[DirectEncryption(uhdr={Algorithm: Direct, KID: b'direct'})])
    msg.key = SymmetricKey.generate_key(16, {KpAlg: A128GCM, KpKeyOps: [EncryptOp, DecryptOp]})
    decoded = EncMessage.decode(msg.encode())

    with pytest.raises(CoseException):
        decoded.bind_recipient((0,))


def test_bind_recipient_rejects_recipient_without_algorithm():
    msg = EncMessage(phdr={Algorithm: A128GCM},
                     uhdr={IV: NONCE},
                     payload=CONTENT,
                     recipients=[KeyWrap(uhdr={KID: b'no-alg'})])

    with pytest.raises(CoseException):
        msg.bind_recipient((0,))


@pytest.mark.parametrize("path,expected_kids", [
    ((0,), (b'alpha',)),
    ((1, 0), (b'beta', b'gamma')),
    ((1, 1), (b'beta', None)),              # missing KID -> None
    ((2, 0, 0), (b'alpha', b'epsilon', b'alpha')),  # duplicate KIDs are preserved
])
def test_bind_recipient_kids(archive, path, expected_kids):
    view = archive.bind_recipient(path)

    assert isinstance(view, RecipientView)
    assert view.kids == expected_kids
    assert isinstance(view.kids, tuple)


@pytest.mark.parametrize("path,kid", [
    ((0,), b'alpha'),
    ((1, 0), b'gamma'),
    ((1, 1), b'delta'),
    ((2, 0, 0), b'zeta'),
])
def test_view_decrypt_roundtrip(archive, leaf_keys, path, kid):
    view = archive.bind_recipient(path)

    assert view.decrypt(lambda kids: leaf_keys[kid]) == CONTENT


def test_view_decrypt_passes_kids_to_callback_once(archive, leaf_keys):
    view = archive.bind_recipient((2, 0, 0))
    seen = []

    def resolve(kids):
        seen.append(kids)
        return leaf_keys[b'zeta']

    assert view.decrypt(resolve) == CONTENT
    assert seen == [view.kids]


def test_view_decrypt_uses_data_bound_at_bind_time(archive, leaf_keys):
    view = archive.bind_recipient((1, 0))
    kids = view.kids

    # other code rewrites the message while the key is being fetched
    archive.payload = b'\x00' * len(archive.payload)
    archive.external_aad = b'tampered-aad'
    archive.uhdr_update({IV: b'\x00' * 12})
    archive.phdr_update({KID: b'tampered'})
    archive.recipients[1].payload = b'\x00' * 32
    archive.recipients[1].recipients[0].payload = b'\x00' * 48
    archive.recipients[1].recipients[0].uhdr_update({KID: b'renamed'})

    assert view.kids == kids
    assert view.decrypt(lambda k: leaf_keys[b'gamma']) == CONTENT


def test_view_decrypt_does_not_modify_message(archive, leaf_keys):
    view = archive.bind_recipient((1, 0))

    before = (archive.payload, archive.external_aad, archive.phdr_encoded, archive.key,
              [r.payload for r in archive.recipients],
              [r.payload for r in archive.recipients[1].recipients],
              archive.recipients[1].recipients[0].get_attr(KID))

    assert view.decrypt(lambda kids: leaf_keys[b'gamma']) == CONTENT
    with pytest.raises(CoseException):
        view.decrypt(lambda kids: SymmetricKey.generate_key(32))

    after = (archive.payload, archive.external_aad, archive.phdr_encoded, archive.key,
             [r.payload for r in archive.recipients],
             [r.payload for r in archive.recipients[1].recipients],
             archive.recipients[1].recipients[0].get_attr(KID))

    assert before == after


def test_view_decrypt_resolves_key_fresh_on_every_call(archive, leaf_keys):
    view = archive.bind_recipient((1, 0))
    calls = []

    def resolve(kids):
        calls.append(kids)
        return leaf_keys[b'gamma']

    assert view.decrypt(resolve) == CONTENT

    # a later call must not reuse the previously resolved (or unwrapped) keys
    with pytest.raises(CoseException):
        view.decrypt(lambda kids: SymmetricKey.generate_key(32))

    # and a failed call must not latch an error state either
    assert view.decrypt(resolve) == CONTENT
    assert calls == [view.kids, view.kids]


def test_view_decrypt_concurrent_calls_are_independent(archive, leaf_keys):
    view = archive.bind_recipient((1, 0))
    entered = threading.Event()
    proceed = threading.Event()
    outcome = []

    def hanging_resolve(kids):
        entered.set()
        assert proceed.wait(timeout=10)
        return leaf_keys[b'gamma']

    worker = threading.Thread(target=lambda: outcome.append(view.decrypt(hanging_resolve)))
    worker.start()

    try:
        assert entered.wait(timeout=5)
        # the other call on the same view completes while the first callback is stuck
        assert view.decrypt(lambda kids: leaf_keys[b'gamma']) == CONTENT
    finally:
        proceed.set()
        worker.join(timeout=5)

    assert outcome == [CONTENT]


def test_view_decrypt_callback_exception(archive):
    view = archive.bind_recipient((1, 0))

    def resolve(kids):
        raise RuntimeError("key store unavailable")

    with pytest.raises(CoseException):
        view.decrypt(resolve)


def test_view_decrypt_uncallable_callback(archive):
    view = archive.bind_recipient((1, 0))

    with pytest.raises(CoseException):
        view.decrypt(None)


@pytest.mark.parametrize("returned", [None, b'\x00' * 32, "key", 42])
def test_view_decrypt_rejects_non_symmetric_key(archive, returned):
    view = archive.bind_recipient((1, 0))

    with pytest.raises(CoseException):
        view.decrypt(lambda kids: returned)


def test_view_decrypt_rejects_mismatched_key_algorithm(archive, leaf_keys):
    view = archive.bind_recipient((1, 0))  # leaf recipient uses A256KW

    key = SymmetricKey(k=leaf_keys[b'gamma'].k, optional_params={KpAlg: A128KW})
    with pytest.raises(CoseException):
        view.decrypt(lambda kids: key)


def test_view_decrypt_rejects_key_without_unwrap_op(archive, leaf_keys):
    view = archive.bind_recipient((1, 0))

    key = SymmetricKey(k=leaf_keys[b'gamma'].k, optional_params={KpKeyOps: [WrapOp]})
    with pytest.raises(CoseException):
        view.decrypt(lambda kids: key)


def test_view_decrypt_accepts_key_with_matching_constraints(archive, leaf_keys):
    view = archive.bind_recipient((1, 0))

    key = SymmetricKey(k=leaf_keys[b'gamma'].k,
                       optional_params={KpAlg: A256KW, KpKeyOps: [UnwrapOp, WrapOp]})
    assert view.decrypt(lambda kids: key) == CONTENT


def test_view_decrypt_accepts_unconstrained_key(archive, leaf_keys):
    view = archive.bind_recipient((1, 0))

    # no algorithm and no key operations attached to the key
    key = SymmetricKey(k=leaf_keys[b'gamma'].k)
    assert view.decrypt(lambda kids: key) == CONTENT


def test_view_decrypt_unwrap_failure(archive):
    view = archive.bind_recipient((1, 0))

    # valid but incorrect 32-byte key: passes key checks, fails unwrapping
    with pytest.raises(CoseException):
        view.decrypt(lambda kids: SymmetricKey.generate_key(32))


def test_view_decrypt_authentication_failure(archive, leaf_keys):
    # tamper with the ciphertext before binding
    archive.payload = archive.payload[:-1] + bytes([archive.payload[-1] ^ 0x01])
    view = archive.bind_recipient((1, 0))

    with pytest.raises(CoseException):
        view.decrypt(lambda kids: leaf_keys[b'gamma'])


def test_view_decrypt_wrong_external_aad_fails(archive, leaf_keys):
    archive.external_aad = b'wrong-aad'
    view = archive.bind_recipient((1, 0))

    with pytest.raises(CoseException):
        view.decrypt(lambda kids: leaf_keys[b'gamma'])


def test_view_decrypt_only_uses_selected_path(archive, leaf_keys):
    # corrupt the wrapped CEK of an unselected recipient before binding
    archive.recipients[0].payload = b'\x00' * len(archive.recipients[0].payload)
    view = archive.bind_recipient((1, 0))

    assert view.decrypt(lambda kids: leaf_keys[b'gamma']) == CONTENT


def test_classic_decrypt_still_works(archive, leaf_keys):
    recipient = archive.recipients[0]
    recipient.key = leaf_keys[b'alpha']

    assert archive.decrypt(recipient) == CONTENT


def test_binding_does_not_require_keys(archive):
    # binding and inspecting kids must not fetch any key material
    view = archive.bind_recipient((2, 0, 0))

    assert view.kids == (b'alpha', b'epsilon', b'alpha')
    assert archive.key is None
    assert all(r.key is None for r in archive.recipients)
