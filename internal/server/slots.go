package server

import "context"

// admit takes a place among the requests that are scanning or waiting to
// scan. It fails at once when there is none; call release when done.
func (h *handler) admit() (release func(), ok bool) {
	select {
	case h.admitted <- struct{}{}:
		return func() { <-h.admitted }, true
	default:
		return nil, false
	}
}

// acquireSlot waits for a scan slot. Call release when done with it.
func (h *handler) acquireSlot(ctx context.Context) (release func(), err error) {
	select {
	case h.scanSlots <- struct{}{}:
		return func() { <-h.scanSlots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// inSlot runs build in a scan slot and encodes its result as JSON there too:
// masking, building and encoding the response grow with the content as much
// as the scan does. The deadline of ctx covers all of it; only writing the
// encoded response, which waits on the client, happens after the slot is
// freed.
func (h *handler) inSlot(ctx context.Context, build func() (any, error)) ([]byte, error) {
	release, err := h.acquireSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	v, err := build()
	if err != nil {
		return nil, err
	}
	body, err := encodeJSON(v)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return body, nil
}
