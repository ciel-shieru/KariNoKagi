package admission

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"

	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	cradmission "sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

// MaxAdmissionBodyBytes bounds incoming AdmissionReview payloads to prevent
// memory exhaustion attacks while exceeding Kubernetes' etcd object limit.
const MaxAdmissionBodyBytes = 3 << 20 // 3 MiB

// NewHTTPHandler wraps a controller-runtime admission.Handler as a standalone
// fail-closed HTTP handler for /mutate-pod, enforcing POST-only requests,
// application/json Content-Type, MaxBytesReader limits, strict AdmissionReview
// v1 JSON decoding, panic recovery, and Allowed=false responses on every error.
func NewHTTPHandler(handler cradmission.Handler, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeFailClosedReview(w, http.StatusMethodNotAllowed, "", "method not allowed: expected POST")
			return
		}

		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			writeFailClosedReview(w, http.StatusUnsupportedMediaType, "", "unsupported Content-Type: expected application/json")
			return
		}
		if r.Body == nil {
			writeFailClosedReview(w, http.StatusBadRequest, "", "admission request body must not be empty")
			return
		}

		limitedBody := http.MaxBytesReader(w, r.Body, MaxAdmissionBodyBytes)
		defer func() {
			_ = limitedBody.Close()
		}()

		rawBody, err := io.ReadAll(limitedBody)
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeFailClosedReview(w, http.StatusRequestEntityTooLarge, "", "admission request body exceeds maximum size")
				return
			}
			logger.WarnContext(r.Context(), "failed reading admission request body", "error", err)
			writeFailClosedReview(w, http.StatusBadRequest, "", "failed to read admission request body")
			return
		}

		rawDoc, err := decodeStrictJSONMap(rawBody)
		if err != nil {
			writeFailClosedReview(w, http.StatusBadRequest, "", "malformed AdmissionReview JSON")
			return
		}
		if err := validateAdmissionReviewSchemaKeys(rawDoc); err != nil {
			writeFailClosedReview(w, http.StatusBadRequest, "", "invalid AdmissionReview JSON schema keys")
			return
		}

		var review admissionv1.AdmissionReview
		if err := json.Unmarshal(rawBody, &review); err != nil {
			writeFailClosedReview(w, http.StatusBadRequest, "", "malformed AdmissionReview JSON")
			return
		}
		if review.APIVersion != admissionv1.SchemeGroupVersion.String() {
			writeFailClosedReview(w, http.StatusBadRequest, "", "unsupported AdmissionReview apiVersion: expected admission.k8s.io/v1")
			return
		}
		if review.Kind != "AdmissionReview" {
			writeFailClosedReview(w, http.StatusBadRequest, "", "unsupported AdmissionReview kind: expected AdmissionReview")
			return
		}
		if review.Request == nil {
			writeFailClosedReview(w, http.StatusBadRequest, "", "AdmissionReview.request must not be nil")
			return
		}

		reqUID := review.Request.UID
		if handler == nil {
			logger.ErrorContext(r.Context(), "admission HTTP handler invoked with nil handler", "uid", string(reqUID))
			writeFailClosedReview(w, http.StatusInternalServerError, reqUID, "admission handler is not configured")
			return
		}

		crReq := cradmission.Request{AdmissionRequest: *review.Request}
		resp, panicked := invokeHandlerSafely(r, handler, crReq, logger)
		if panicked {
			writeFailClosedReview(w, http.StatusInternalServerError, reqUID, "internal admission webhook error")
			return
		}

		if err := resp.Complete(crReq); err != nil {
			logger.ErrorContext(r.Context(), "failed completing admission response", "uid", string(reqUID), "error", err)
			writeFailClosedReview(w, http.StatusInternalServerError, reqUID, "failed to encode admission response")
			return
		}

		out := admissionv1.AdmissionReview{
			TypeMeta: metav1.TypeMeta{
				APIVersion: admissionv1.SchemeGroupVersion.String(),
				Kind:       "AdmissionReview",
			},
			Response: &resp.AdmissionResponse,
		}
		writeReviewJSON(w, http.StatusOK, out, logger)
	})
}

func invokeHandlerSafely(
	r *http.Request,
	handler cradmission.Handler,
	req cradmission.Request,
	logger *slog.Logger,
) (resp cradmission.Response, panicked bool) {
	defer func() {
		if rec := recover(); rec != nil {
			panicked = true
			logger.ErrorContext(r.Context(), "panic recovered in admission webhook handler", "uid", string(req.UID))
		}
	}()
	return handler.Handle(r.Context(), req), false
}

func writeFailClosedReview(w http.ResponseWriter, statusCode int, uid types.UID, msg string) {
	out := admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{
			APIVersion: admissionv1.SchemeGroupVersion.String(),
			Kind:       "AdmissionReview",
		},
		Response: &admissionv1.AdmissionResponse{
			UID:     uid,
			Allowed: false,
			Result: &metav1.Status{
				Code:    int32(statusCode), //nolint:gosec // HTTP status codes are always within int32 range.
				Status:  metav1.StatusFailure,
				Message: msg,
			},
		},
	}
	writeReviewJSON(w, statusCode, out, nil)
}

func writeReviewJSON(w http.ResponseWriter, statusCode int, review admissionv1.AdmissionReview, logger *slog.Logger) {
	payload, err := json.Marshal(review)
	if err != nil {
		if logger != nil {
			logger.Error("failed to marshal AdmissionReview response", "error", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","response":{"allowed":false,"status":{"code":500,"status":"Failure","message":"internal serialization error"}}}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(statusCode)
	_, _ = w.Write(payload)
}
