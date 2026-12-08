import os
from typing import Callable, List, NamedTuple, Optional, Tuple, Type, TYPE_CHECKING

import cbor2

from pycose import utils, headers
from pycose.algorithms import CoseAlgorithm, A128GCM, A128KW, A192KW, A256KW
from pycose.exceptions import CoseException
from pycose.keys.keyops import EncryptOp, UnwrapOp
from pycose.keys.keyparam import KpAlg, KpKeyOps
from pycose.keys.symmetric import SymmetricKey
from pycose.messages import enccommon, cosemessage
from pycose.messages.recipient import DirectEncryption, DirectKeyAgreement, KeyWrap, KeyAgreementWithKeyWrap, \
    CoseRecipient

if TYPE_CHECKING:
    from pycose.keys.symmetric import SK
    from pycose.messages.recipient import Recipient

CBOR = bytes


class _BoundLayer(NamedTuple):
    """ Recipient data of a single layer on a bound path, captured at binding time. """

    alg: Type[CoseAlgorithm]
    kid: Optional[bytes]
    payload: Optional[bytes]


class RecipientView:
    """
    Immutable view on a single recipient path of an :class:`~pycose.messages.encmessage.EncMessage`,
    created by :func:`~pycose.messages.encmessage.EncMessage.bind_recipient`.

    The view captures the recipient data of the selected path, the ciphertext, the IV, the raw protected
    header bytes and the external AAD at binding time. Later modifications of the COSE message do not
    influence decryption through the view, and decryption through the view never modifies the COSE message.

    The view is stateless with respect to key material: every call to :func:`decrypt` resolves the key
    through the supplied callback and no resolved or unwrapped keys are retained between calls.
    """

    __slots__ = ('_context', '_phdr_encoded', '_external_aad', '_iv', '_ciphertext', '_layers', '_kids')

    def __init__(self,
                 context: str,
                 phdr_encoded: bytes,
                 external_aad: bytes,
                 iv: Optional[bytes],
                 ciphertext: bytes,
                 layers: List[_BoundLayer]):
        self._context = context
        self._phdr_encoded = phdr_encoded
        self._external_aad = external_aad
        self._iv = iv
        self._ciphertext = ciphertext
        self._layers = tuple(layers)
        self._kids = tuple(layer.kid for layer in self._layers)

    @property
    def kids(self) -> Tuple[Optional[bytes], ...]:
        """
        The KIDs along the bound path, from the outermost to the innermost (leaf) recipient.
        Layers that carry no KID are represented by ``None``.
        """

        return self._kids

    def decrypt(self, resolve_key: Callable[[Tuple[Optional[bytes], ...]], 'SK']) -> bytes:
        """
        Decrypt the content of the bound COSE_Encrypt message.

        The callback is invoked exactly once with :attr:`kids` and must return the key encryption key of
        the leaf recipient as a :class:`~pycose.keys.symmetric.SymmetricKey`. If the key carries an
        algorithm, it must match the algorithm of the leaf recipient; if it carries a non-empty key_ops
        list, it must allow the unwrap operation. The key unwrapped at each layer is used to unwrap the
        layer above it, and the key unwrapped at the outermost layer decrypts and authenticates the
        content. The plaintext is only returned if authentication succeeds.

        :param resolve_key: Callback that maps :attr:`kids` to the leaf recipient's key encryption key.
        :raises CoseException: If the callback fails, the resolved key is invalid, or unwrapping or \
            authentication of the content fails.
        :returns: The decrypted plaintext as bytes.
        """

        try:
            kek = resolve_key(self._kids)
        except Exception as err:
            raise CoseException("Key resolution callback failed") from err

        leaf_alg = self._layers[-1].alg

        if not isinstance(kek, SymmetricKey):
            raise CoseException(f"Key resolver must return a {SymmetricKey.__name__}, "
                                f"not {type(kek).__name__}")

        if kek.alg is not None and kek.alg is not leaf_alg:
            raise CoseException(f"Algorithm of the resolved key does not match the leaf recipient "
                                f"algorithm {leaf_alg.fullname}")

        if len(kek.key_ops) and UnwrapOp not in kek.key_ops:
            raise CoseException("Resolved key must allow the unwrap key operation")

        if self._iv is None:
            raise CoseException("Bound message does not carry an IV")

        try:
            key_bytes = kek.k

            # unwrap from the leaf recipient towards the outermost recipient
            for layer in reversed(self._layers):
                key_bytes = layer.alg.key_unwrap(SymmetricKey(k=key_bytes), layer.payload)

            if len(key_bytes) != A128GCM.get_key_length():
                raise CoseException("Unwrapped CEK does not match the A128GCM key length")

            aad = cbor2.dumps([self._context, self._phdr_encoded, self._external_aad])

            return A128GCM.decrypt(key=SymmetricKey(k=key_bytes),
                                   nonce=self._iv,
                                   ciphertext=self._ciphertext,
                                   aad=aad)
        except CoseException:
            raise
        except Exception as err:
            raise CoseException("Failed to decrypt the content through the bound recipient path") from err

    def __repr__(self) -> str:
        return f'<RecipientView: [kids={self._kids}]>'


@cosemessage.CoseMessage.record_cbor_tag(96)
class EncMessage(enccommon.EncCommon):
    context = "Encrypt"
    cbor_tag = 96

    @classmethod
    def from_cose_obj(cls, cose_obj: list, allow_unknown_attributes: bool) -> 'EncMessage':
        msg = super().from_cose_obj(cose_obj, allow_unknown_attributes)

        try:
            msg.recipients = [CoseRecipient.create_recipient(r, allow_unknown_attributes, context='Enc_Recipient') for r
                              in cose_obj.pop(0)]
        except (IndexError, ValueError):
            msg.recipients = []
        return msg

    def __init__(self,
                 phdr: Optional[dict] = None,
                 uhdr: Optional[dict] = None,
                 payload: bytes = b'',
                 external_aad: bytes = b'',
                 key: Optional['SK'] = None,
                 recipients: Optional[List['Recipient']] = None,
                 *args,
                 **kwargs):
        """
        Create a COSE_Encrypt message.

        :param phdr: Protected header.
        :param uhdr: Unprotected header.
        :param payload: The payload of the COSE_Encrypt message.
        :param external_aad: External additional data (is authenticated by not included in the final message)
        :param recipients: An optional list of :class:`~pycose.messages.recipient.CoseRecipient` objects.
        """

        super().__init__(phdr, uhdr, payload, external_aad, key, *args, **kwargs)

        self._recipients = []
        self.recipients = recipients

    def encode(self, tag: bool = True, encrypt: bool = True, *args, **kwargs) -> CBOR:
        """ Encodes and protects the COSE_Encrypt message """

        # encode/wrap_cek the base fields
        if encrypt:
            message = [self.phdr_encoded, self.uhdr_encoded, self.encrypt()]
        else:
            message = [self.phdr_encoded, self.uhdr_encoded, self.payload]

        if len(self.recipients):
            message.append([r.encode(target_alg=self.get_attr(headers.Algorithm)) for r in self.recipients])

        res = super(EncMessage, self).encode(message, tag)
        return res

    def encrypt(self, *args, **kwargs) -> bytes:
        target_algorithm = self.get_attr(headers.Algorithm)

        r_types = CoseRecipient.verify_recipients(self.recipients)

        if DirectEncryption in r_types:
            # key should already be known
            payload = super(EncMessage, self).encrypt()

        elif DirectKeyAgreement in r_types:
            self.key = self.recipients[0].compute_cek(target_algorithm, "encrypt")
            payload = super(EncMessage, self).encrypt()

        elif KeyWrap in r_types or KeyAgreementWithKeyWrap in r_types:
            key_bytes = os.urandom(self.get_attr(headers.Algorithm).get_key_length())
            for r in self.recipients:
                if r.payload == b'':
                    r.payload = key_bytes
                else:
                    key_bytes = r.payload
                r.encrypt(target_algorithm)
            self.key = SymmetricKey(k=key_bytes, optional_params={KpAlg: target_algorithm, KpKeyOps: [EncryptOp]})
            payload = super(EncMessage, self).encrypt()

        else:
            raise CoseException('Unsupported COSE recipient class')

        return payload

    def bind_recipient(self, path: Tuple[int, ...]) -> 'RecipientView':
        """
        Bind a recipient path of this message to an immutable :class:`RecipientView`.

        The path selects one recipient per layer, starting from the recipients of this message, by
        zero-based indices. It must end at a leaf recipient (a recipient without nested recipients).
        Binding only supports A128GCM as content encryption algorithm and A128KW, A192KW or A256KW on
        every selected recipient layer. No keys are fetched at binding time; key resolution is deferred
        to :func:`RecipientView.decrypt`.

        The returned view captures the recipient data of the selected path, the ciphertext, the IV, the
        raw protected header bytes and the external AAD, so later modifications of this message do not
        affect decryption through the view.

        :param path: Non-empty tuple of zero-based, non-negative recipient indices, one per layer.
        :raises ValueError: If the path is not a non-empty tuple of non-negative integers (booleans \
            are not valid indices).
        :raises CoseException: If the path does not exist, does not end at a leaf recipient, or an \
            unsupported algorithm is selected by the path.
        :returns: A :class:`RecipientView` bound to the selected recipient path.
        """

        if not isinstance(path, tuple) or len(path) == 0:
            raise ValueError("Recipient path must be a non-empty tuple of zero-based recipient indices")

        for index in path:
            if isinstance(index, bool) or not isinstance(index, int) or index < 0:
                raise ValueError("Recipient path elements must be non-negative integers, "
                                 "booleans are not valid indices")

        if self.get_attr(headers.Algorithm) is not A128GCM:
            raise CoseException("Bound decryption only supports A128GCM as content encryption algorithm")

        layers = []
        recipients = self.recipients

        for index in path:
            if index >= len(recipients):
                raise CoseException(f"Recipient path {path} does not exist in the message")

            recipient = recipients[index]
            alg = recipient.get_attr(headers.Algorithm)

            if alg not in (A128KW, A192KW, A256KW):
                raise CoseException(f"Unsupported recipient algorithm on the bound path: {alg}")

            layers.append(_BoundLayer(alg=alg, kid=recipient.get_attr(headers.KID), payload=recipient.payload))
            recipients = recipient.recipients

        if len(recipients) > 0:
            raise CoseException(f"Recipient path {path} does not end at a leaf recipient")

        return RecipientView(context=self.context,
                             phdr_encoded=self.phdr_encoded,
                             external_aad=self.external_aad,
                             iv=self.get_attr(headers.IV),
                             ciphertext=self.payload,
                             layers=layers)

    def decrypt(self, recipient: 'Recipient', *args, **kwargs) -> bytes:
        target_algorithm = self.get_attr(headers.Algorithm)

        # check if recipient exists
        if not CoseRecipient.has_recipient(recipient, self.recipients):
            raise CoseException(f"Cannot find recipient: {recipient}")

        r_types = CoseRecipient.verify_recipients(self.recipients)

        if DirectEncryption in r_types:
            # key should already be known
            payload = super(EncMessage, self).decrypt()

        elif DirectKeyAgreement in r_types or KeyWrap in r_types or KeyAgreementWithKeyWrap in r_types:
            self.key = recipient.compute_cek(target_algorithm, "decrypt")
            payload = super(EncMessage, self).decrypt()
        else:
            raise CoseException('Unsupported COSE recipient class')

        return payload

    @property
    def recipients(self) -> List['Recipient']:
        return self._recipients

    @recipients.setter
    def recipients(self, recipients: List['Recipient']) -> None:

        if recipients is None:
            self._recipients = []
        else:
            for r in recipients:
                if not issubclass(type(r), CoseRecipient):
                    raise TypeError(f"Recipient must be a subclass of {CoseRecipient}")
                self._recipients.append(r)

    def __repr__(self) -> str:
        phdr, uhdr = self._hdr_repr()
        rcpts = str(self.recipients)

        return f'<COSE_Encrypt: [{phdr}, {uhdr}, {utils.truncate(self._payload)}, {rcpts}]>'
