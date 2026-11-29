package types

import (
	"encoding/binary"
	"hash/fnv"
)

func (f FlowID) MarshalBinary() ([]byte, error) {
	enc := append([]byte{}, f.Src.Addr().AsSlice()...)
	enc = append(enc, f.Dst.Addr().AsSlice()...)
	enc = binary.LittleEndian.AppendUint16(enc, f.Src.Port())
	enc = binary.LittleEndian.AppendUint16(enc, f.Dst.Port())
	return enc, nil
}

func HashFlowID(flowID FlowID) uint64 {
	// Encoding a flowID will never fail!
	enc, _ := flowID.MarshalBinary()

	h := fnv.New64a()
	h.Write(enc)
	hash := h.Sum64()

	return hash
}
