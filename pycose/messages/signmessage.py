# COSE_Sign = [
#    Headers,
#    payload: bstr / nil,
#    signatures: [+ COSE_Signature]
# ]

import abc
from threading import RLock
from typing import Any, Optional, List

import cbor2

from pycose import utils
from pycose.exceptions import CoseException
from pycose.messages.cosemessage import CoseMessage
from pycose.messages.signer import CoseSignature


class _SignMessage(CoseMessage, metaclass=abc.ABCMeta):
    @property
    @abc.abstractmethod
    def context(self) -> str:
        """ Getter for the context of the message. """
        raise NotImplementedError

    @classmethod
    def from_cose_obj(cls, cose_obj, allow_unknown_attributes: bool) -> '_SignMessage':
        """ Parses COSE_Sign messages. """

        msg: '_SignMessage' = super().from_cose_obj(cose_obj, allow_unknown_attributes)

        signers = []
        for r in cose_obj.pop(0):
            signers.append(CoseSignature.from_cose_obj(r, allow_unknown_attributes))

        msg.signers = signers
        return msg

    def __init__(self,
                 phdr: Optional[dict] = None,
                 uhdr: Optional[dict] = None,
                 payload: Optional[bytes] = None,
                 signers: Optional[List[CoseSignature]] = None,
                 *args,
                 **kwargs):

        super(_SignMessage, self).__init__(phdr, uhdr, payload, external_aad=b'', key=None, *args, **kwargs)

        # guards the signer list; a signer's _lock guards its _parent and _engaged
        self._lock = RLock()
        self._signers: List[CoseSignature] = list()

        if signers is not None:
            self.signers = signers

    @property
    def signers(self) -> List[CoseSignature]:
        """
        The signers of the message.

        A copy of the internal list is returned, so reordering or mutating it
        never changes the membership or order of the message. Each
        :class:`~pycose.messages.signer.CoseSignature` can belong to at most one
        message at a time and appears at most once in the list.

        :returns: Returns a copy of the list of signers as CoseSignature objects.
        """
        with self._lock:
            return list(self._signers)

    @signers.setter
    def signers(self, signers: List[CoseSignature]):
        if not isinstance(signers, list):
            raise CoseException("Signers must be of type list")

        # cheap pre-checks; the authoritative checks happen once all locks are held
        for s in signers:
            if not isinstance(s, CoseSignature):
                raise CoseException("Signers must be of type CoseSignature")
        if len({id(s) for s in signers}) != len(signers):
            raise CoseException("A signer can only appear once in the signer list")

        new_signers: List[CoseSignature] = list(signers)
        while True:
            # every signer touched here, plus every message currently owning one
            # of them: locking all owners makes a detach-plus-reattach transfer
            # between two messages effectively atomic
            touched_signers: List[CoseSignature] = list(dict.fromkeys(list(self._signers) + new_signers))
            owners: List[Any] = list(dict.fromkeys(
                [self] + [s._parent for s in touched_signers if s._parent is not None]))
            guarded: List[Any] = list(dict.fromkeys(owners + touched_signers))
            locks = sorted((obj._lock for obj in guarded), key=id)
            for lock in locks:
                lock.acquire()
            acquired = True
            try:
                # re-validate ownership while all relevant locks are held
                for s in new_signers:
                    if s._parent is not None and s._parent is not self:
                        raise CoseException("Signer is already attached to another SignMessage")

                busy = next((s for s in touched_signers if s._engaged), None)
                if busy is not None:
                    # an in-flight encode is signing one of these signatures;
                    # release every lock while waiting so the encode can finish
                    for lock in reversed(locks):
                        lock.release()
                    acquired = False
                    with busy._condition:
                        while busy._engaged:
                            busy._condition.wait()
                    # ownership may have changed meanwhile, start over
                    continue

                # commit: detach signers that leave the message, attach the new ones
                for s in self._signers:
                    if s not in new_signers:
                        s._parent = None
                for s in new_signers:
                    s._parent = self

                # keep an internal copy so later caller mutations cannot reach us
                self._signers = list(new_signers)
                return
            finally:
                if acquired:
                    for lock in reversed(locks):
                        lock.release()

    def encode(self, tag: bool = True, detached_payload: Optional[bytes] = None, *args, **kwargs) -> bytes:
        """ Encodes and protects the COSE_Sign message. """

        # Freeze the roster and its order at one point in time, before the first
        # signature is computed.
        with self._lock:
            roster: List[CoseSignature] = list(self._signers)

        # Reserve every frozen signer before signing any of them. Reserved
        # signers keep their ownership and signature inputs for the whole encode;
        # a concurrent signer-list replacement that would detach one waits until
        # this encode finishes. A signer which already moved away after the
        # snapshot is not part of this message anymore and is therefore skipped.
        reserved: List[CoseSignature] = []
        try:
            for signer in roster:
                if signer._reserve_for_encoding(self):
                    reserved.append(signer)

            encoded_signers = [signer.encode(detached_payload) for signer in reserved]
        finally:
            for signer in reserved:
                signer._release_from_encoding()

        message: list = [self.phdr_encoded, self.uhdr_encoded, self.payload]

        if len(encoded_signers):
            message.append(encoded_signers)

        if tag:
            encoded: bytes = cbor2.dumps(cbor2.CBORTag(self.cbor_tag, message),
                                         default=self._custom_cbor_encoder)
        else:
            encoded = cbor2.dumps(message, default=self._custom_cbor_encoder)

        return encoded

    def __repr__(self) -> str:
        phdr, uhdr = self._hdr_repr()

        return f'<COSE_Sign: [{phdr}, {uhdr}, {utils.truncate(self._payload)}, {self._signers}]>'


@CoseMessage.record_cbor_tag(98)
class SignMessage(_SignMessage):
    cbor_tag = 98
    context = "Signature"
