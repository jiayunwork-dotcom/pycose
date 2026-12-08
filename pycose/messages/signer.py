from threading import Condition, RLock
from typing import Optional, TYPE_CHECKING, Union, TypeVar

import cbor2

from pycose import utils
from pycose.messages.signcommon import SignCommon
from pycose.exceptions import CoseException

if TYPE_CHECKING:
    from pycose.keys.ec2 import EC2
    from pycose.keys.okp import OKP
    from pycose.keys.rsa import RSA
    from pycose.messages.signmessage import _SignMessage


class CoseSignature(SignCommon):
    @classmethod
    def from_cose_obj(cls, cose_obj: list, allow_unknown_attributes: bool) -> 'CoseSignature':
        """ Parses COSE_Signature objects. """

        msg: 'CoseSignature' = super().from_cose_obj(cose_obj, allow_unknown_attributes)

        return msg

    def __init__(self,
                 phdr: Optional[dict] = None,
                 uhdr: Optional[dict] = None,
                 signature: bytes = b'',
                 external_aad: Optional[bytes] = b'',
                 key: Optional[Union['EC2', 'OKP', 'RSA']] = None,
                 *args,
                 **kwargs):

        super().__init__(phdr, uhdr, payload=signature, external_aad=external_aad, key=key, *args, **kwargs)

        #: the SignMessage this signature currently belongs to, or None when detached
        self._parent: Optional['_SignMessage'] = None
        #: guards :attr:`_parent` and :attr:`_engaged`
        self._lock = RLock()
        #: notifies ownership changes so list replacements can wait out an encode
        self._condition = Condition(self._lock)
        #: number of in-flight encodings currently signing this signature
        self._engaged = 0

    @property
    def cbor_tag(self):
        return None

    @property
    def signature(self):
        return self._payload

    @signature.setter
    def signature(self, value):
        if not isinstance(value, bytes):
            raise TypeError("Signature must be of type 'bytes'")

        self._payload = value

    def _require_parent(self) -> '_SignMessage':
        """ Returns the owning message or raises when the signature is detached. """
        if self._parent is None:
            raise CoseException("Signature is not attached to a SignMessage")
        return self._parent

    def _reserve_for_encoding(self, parent: '_SignMessage') -> bool:
        """
        Reserves this signature for an in-flight encode of ``parent``.

        Returns ``True`` when the signature still belongs to ``parent`` and is
        reserved for the caller. A signature that moved to another message after
        the encode snapshot is not reserved.
        """
        with self._lock:
            if self._parent is not parent:
                return False
            self._engaged += 1
            return True

    def _release_from_encoding(self) -> None:
        """ Releases a reservation taken with :meth:`_reserve_for_encoding`. """
        with self._lock:
            self._engaged -= 1
            if self._engaged == 0:
                self._condition.notify_all()

    def _create_sig_structure(self, detached_payload: Optional[bytes] = None):
        parent = self._require_parent()

        sign_structure = [parent.context, parent.phdr_encoded]

        if len(self.phdr):
            sign_structure.append(self.phdr_encoded)

        sign_structure.append(self.external_aad)

        if detached_payload is None:
            if parent.payload is None:
                raise CoseException("Missing payload and no detached payload provided")
            sign_structure.append(parent.payload)
        else:
            if parent.payload is not None:
                raise CoseException("Detached payload must be None when payload is set")
            sign_structure.append(detached_payload)

        aad = cbor2.dumps(sign_structure)
        return aad

    def encode(self, detached_payload: Optional[bytes] = None, *args, **kwargs) -> list:
        with self._lock:
            return [self.phdr_encoded, self.uhdr_encoded, self.compute_signature(detached_payload)]

    def __repr__(self) -> str:
        return f'<COSE_Signature: [{self._phdr}, {self._uhdr}, {utils.truncate(self._payload)}]>'


Signer = TypeVar('Signer', bound=CoseSignature)
