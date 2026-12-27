//go:build integration

package integration_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/kaii9/agent-sandbox/internal/domain"
	"github.com/kaii9/agent-sandbox/internal/objectstore"
	"github.com/kaii9/agent-sandbox/internal/runtime"
	"github.com/kaii9/agent-sandbox/internal/runtime/docker"
)

// TestM3DockerMinIOPauseResumeSHA256 verifies real Docker container Pause (streaming
// tar.zst upload to live MinIO + destroying container so 0 active session containers
// remain) followed by Resume into a fresh Warm Pool container with identical file SHA-256.
func TestM3DockerMinIOPauseResumeSHA256(t *testing.T) {
	if os.Getenv("TEST_DOCKER_RUNTIME") != "1" || os.Getenv("TEST_MINIO_ENDPOINT") == "" {
		t.Skip("TEST_DOCKER_RUNTIME=1 and TEST_MINIO_ENDPOINT are required for live Docker+MinIO Pause/Resume test")
	}
	rtName := os.Getenv("TEST_DOCKER_OCI_RUNTIME")
	if rtName == "" {
		rtName = "runc"
	}
	rt, err := docker.New(docker.Config{RuntimeName: rtName})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := rt.Ping(ctx); err != nil {
		t.Fatalf("docker ping: %v", err)
	}

	ak := os.Getenv("TEST_MINIO_ACCESS_KEY")
	if ak == "" {
		ak = "minioadmin"
	}
	sk := os.Getenv("TEST_MINIO_SECRET_KEY")
	if sk == "" {
		sk = "minioadmin"
	}
	minioStore, err := objectstore.NewMinIO(objectstore.MinIOConfig{
		Endpoint:  os.Getenv("TEST_MINIO_ENDPOINT"),
		AccessKey: ak,
		SecretKey: sk,
		Bucket:    "agent-sandbox-m3-it",
		UseSSL:    false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := minioStore.EnsureBucket(ctx); err != nil {
		t.Fatalf("EnsureBucket: %v", err)
	}

	baseURL, client, nodeSrv, nodeID := startSnapshotStack(t, rt, minioStore, domain.TemplateBashAlpine, 0)

	// Create session on live Docker container.
	resp := doReq(t, client, http.MethodPost, baseURL+"/v1/sessions", "key-a", nil, strings.NewReader(`{"template":"bash-alpine"}`))
	var created map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d %+v", resp.StatusCode, created)
	}
	sessID := created["session_id"].(string)

	// Upload a file AND generate a second artifact via Exec inside /workspace.
	payload := []byte(strings.Repeat("pause-resume-sha256-payload-line\n", 512))
	putResp := doReq(t, client, http.MethodPut, baseURL+"/v1/sessions/"+sessID+"/files?path=inputs/dataset.txt", "key-a", nil, strings.NewReader(string(payload)))
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PutFile status = %d", putResp.StatusCode)
	}

	execResp := doReq(t, client, http.MethodPost, baseURL+"/v1/sessions/"+sessID+"/exec", "key-a",
		map[string]string{"Accept": "application/json", "Content-Type": "application/json"},
		strings.NewReader(`{"cmd":["sh","-c","wc -l < /workspace/inputs/dataset.txt > /workspace/out/count.txt"]}`))
	execResp.Body.Close()
	if execResp.StatusCode != http.StatusOK {
		t.Fatalf("Exec status = %d", execResp.StatusCode)
	}

	// Capture expected SHA-256 of generated file before Pause.
	preCountResp := doReq(t, client, http.MethodGet, baseURL+"/v1/sessions/"+sessID+"/files?path=out/count.txt", "key-a", nil, nil)
	preCountBytes, _ := io.ReadAll(preCountResp.Body)
	preCountResp.Body.Close()
	wantDatasetSHA := sha256Hex(payload)
	wantCountSHA := sha256Hex(preCountBytes)

	// Pause: streams tar.zst into live MinIO and destroys active container!
	pauseResp := doReq(t, client, http.MethodPost, baseURL+"/v1/sessions/"+sessID+"/pause", "key-a", nil, nil)
	var paused map[string]any
	_ = json.NewDecoder(pauseResp.Body).Decode(&paused)
	pauseResp.Body.Close()
	if pauseResp.StatusCode != http.StatusOK || paused["state"] != string(domain.SessionStatePaused) {
		t.Fatalf("Pause = %d %+v", pauseResp.StatusCode, paused)
	}
	if nodeSrv.ActiveCount() != 0 {
		t.Fatalf("active session containers after Pause = %d, want 0", nodeSrv.ActiveCount())
	}

	// Confirm underlying Docker container count for this node is strictly 0 after Pause!
	managed, err := rt.ListManaged(ctx, map[string]string{runtime.LabelNodeID: nodeID})
	if err != nil {
		t.Fatal(err)
	}
	if len(managed) != 0 {
		t.Fatalf("expected 0 underlying Docker containers after Pause, got %d (%+v)", len(managed), managed)
	}
	t.Logf("Pause complete: snapshot=%v archive_bytes=%v node_active_sessions=%d docker_containers=%d",
		paused["snapshot_key"], paused["archive_size_bytes"], nodeSrv.ActiveCount(), len(managed))

	// Resume: allocates fresh Warm Pool container & streams tar.zst restore from MinIO.
	resumeResp := doReq(t, client, http.MethodPost, baseURL+"/v1/sessions/"+sessID+"/resume", "key-a", nil, nil)
	var resumed map[string]any
	_ = json.NewDecoder(resumeResp.Body).Decode(&resumed)
	resumeResp.Body.Close()
	if resumeResp.StatusCode != http.StatusOK || resumed["state"] != string(domain.SessionStateActive) {
		t.Fatalf("Resume = %d %+v", resumeResp.StatusCode, resumed)
	}

	// Verify both original uploaded file and Exec-generated file have exact SHA-256 match!
	gotDatasetResp := doReq(t, client, http.MethodGet, baseURL+"/v1/sessions/"+sessID+"/files?path=inputs/dataset.txt", "key-a", nil, nil)
	gotDataset, _ := io.ReadAll(gotDatasetResp.Body)
	gotDatasetResp.Body.Close()
	if sha256Hex(gotDataset) != wantDatasetSHA {
		t.Fatalf("dataset SHA-256 mismatch: got=%s want=%s", sha256Hex(gotDataset), wantDatasetSHA)
	}

	gotCountResp := doReq(t, client, http.MethodGet, baseURL+"/v1/sessions/"+sessID+"/files?path=out/count.txt", "key-a", nil, nil)
	gotCount, _ := io.ReadAll(gotCountResp.Body)
	gotCountResp.Body.Close()
	if sha256Hex(gotCount) != wantCountSHA {
		t.Fatalf("count.txt SHA-256 mismatch: got=%s want=%s", sha256Hex(gotCount), wantCountSHA)
	}

	// Clean destroy.
	delResp := doReq(t, client, http.MethodDelete, baseURL+"/v1/sessions/"+sessID, "key-a", nil, nil)
	delResp.Body.Close()
}
