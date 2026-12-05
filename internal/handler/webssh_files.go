package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	webSSHFileMaxChunkBytes  = 256 << 10 // 256 KiB per WS RPC round-trip
	webSSHFileMaxListEntries = 8192
)

type webSSHFileEntry struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	IsDir    bool   `json:"is_dir"`
	IsLink   bool   `json:"is_link,omitempty"`
	LinkDest string `json:"link_dest,omitempty"`
	Size     int64  `json:"size"`
	Mode     string `json:"mode"`
	ModTime  string `json:"mod_time"`
}

// SetWebSSHPolicyCheck injects the agent-level local WebSSH policy gate.
func (h *ManageHandler) SetWebSSHPolicyCheck(fn func() bool) {
	h.webSSHAllowed = fn
}

func (h *ManageHandler) authorizeWebSSHFileRPC(r *http.Request) (int, string) {
	// Only permit file access over the encrypted, ECDH-authenticated WS RPC channel.
	if r.Header.Get("X-WS-RPC") != "1" || r.RemoteAddr != "ws-rpc" {
		return http.StatusForbidden, "webssh file operations require encrypted WS RPC"
	}
	if h.webSSHAllowed == nil || !h.webSSHAllowed() {
		return http.StatusForbidden, "WebSSH is disabled by local node policy"
	}
	return 0, ""
}

func cleanWebSSHFilePath(raw string, allowHomeFallback bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "~" {
		if !allowHomeFallback {
			return "", errors.New("path is required")
		}
		if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) {
			trimmed = home
		} else {
			trimmed = "/root"
			if _, statErr := os.Stat(trimmed); statErr != nil {
				trimmed = "/"
			}
		}
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", errors.New("invalid path")
	}
	cleaned := filepath.Clean(trimmed)
	if !filepath.IsAbs(cleaned) {
		return "", errors.New("absolute path required")
	}
	return cleaned, nil
}

// HandleWebSSHFiles lists directories and manages folders/file metadata for the WebSSH explorer.
func (h *ManageHandler) HandleWebSSHFiles(w http.ResponseWriter, r *http.Request) {
	if status, msg := h.authorizeWebSSHFileRPC(r); status != 0 {
		writeError(w, status, msg)
		return
	}
	switch r.Method {
	case http.MethodGet:
		h.handleWebSSHListDir(w, r)
	case http.MethodPost:
		h.handleWebSSHFileAction(w, r)
	case http.MethodDelete:
		h.handleWebSSHFileDelete(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *ManageHandler) handleWebSSHListDir(w http.ResponseWriter, r *http.Request) {
	dirPath, err := cleanWebSSHFilePath(r.URL.Query().Get("path"), true)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	info, err := os.Stat(dirPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "directory not found")
			return
		}
		writeError(w, http.StatusBadRequest, "cannot access path: "+err.Error())
		return
	}
	if !info.IsDir() {
		writeError(w, http.StatusBadRequest, "path is not a directory")
		return
	}
	dirEntries, err := os.ReadDir(dirPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read directory: "+err.Error())
		return
	}
	entries := make([]webSSHFileEntry, 0, len(dirEntries))
	for _, entry := range dirEntries {
		name := entry.Name()
		fullPath := filepath.Join(dirPath, name)
		lstat, err := entry.Info()
		if err != nil {
			continue
		}
		isLink := lstat.Mode()&os.ModeSymlink != 0
		isDir := entry.IsDir()
		size := lstat.Size()
		linkDest := ""
		if isLink {
			if target, err := os.Readlink(fullPath); err == nil {
				linkDest = target
			}
			if targetStat, err := os.Stat(fullPath); err == nil {
				isDir = targetStat.IsDir()
				if !isDir {
					size = targetStat.Size()
				}
			}
		}
		entries = append(entries, webSSHFileEntry{
			Name:     name,
			Path:     fullPath,
			IsDir:    isDir,
			IsLink:   isLink,
			LinkDest: linkDest,
			Size:     size,
			Mode:     lstat.Mode().String(),
			ModTime:  lstat.ModTime().UTC().Format("2006-01-02 15:04:05"),
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		li, lj := strings.ToLower(entries[i].Name), strings.ToLower(entries[j].Name)
		if li != lj {
			return li < lj
		}
		return entries[i].Name < entries[j].Name
	})
	truncated := false
	if len(entries) > webSSHFileMaxListEntries {
		entries = entries[:webSSHFileMaxListEntries]
		truncated = true
	}
	parent := filepath.Dir(dirPath)
	if parent == dirPath {
		parent = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success":   true,
		"path":      dirPath,
		"parent":    parent,
		"truncated": truncated,
		"entries":   entries,
	})
}

func (h *ManageHandler) handleWebSSHFileAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
		Path   string `json:"path"`
		Target string `json:"target"`
		Mode   string `json:"mode"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid file action payload")
		return
	}
	cleanPath, err := cleanWebSSHFilePath(req.Path, false)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch req.Action {
	case "mkdir":
		if cleanPath == "/" {
			writeError(w, http.StatusBadRequest, "cannot create root directory")
			return
		}
		if err := os.MkdirAll(cleanPath, 0o755); err != nil {
			writeError(w, http.StatusInternalServerError, "mkdir failed: "+err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"success": true, "path": cleanPath})
	case "rename":
		if cleanPath == "/" {
			writeError(w, http.StatusBadRequest, "cannot rename root directory")
			return
		}
		cleanTarget, err := cleanWebSSHFilePath(req.Target, false)
		if err != nil || cleanTarget == "/" {
			writeError(w, http.StatusBadRequest, "valid target path required")
			return
		}
		if err := os.Rename(cleanPath, cleanTarget); err != nil {
			writeError(w, http.StatusInternalServerError, "rename failed: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "path": cleanTarget})
	case "chmod":
		if len(req.Mode) < 3 || len(req.Mode) > 4 {
			writeError(w, http.StatusBadRequest, "mode must be 3 or 4 octal digits")
			return
		}
		parsed, err := strconv.ParseUint(req.Mode, 8, 32)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid octal mode")
			return
		}
		if err := os.Chmod(cleanPath, os.FileMode(parsed)); err != nil {
			writeError(w, http.StatusInternalServerError, "chmod failed: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "path": cleanPath})
	default:
		writeError(w, http.StatusBadRequest, "unsupported file action")
	}
}

func (h *ManageHandler) handleWebSSHFileDelete(w http.ResponseWriter, r *http.Request) {
	cleanPath, err := cleanWebSSHFilePath(r.URL.Query().Get("path"), false)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch cleanPath {
	case "/", "/root", "/etc", "/usr", "/var", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys", "/home":
		writeError(w, http.StatusBadRequest, "refusing to delete critical system root path")
		return
	}
	recursive := r.URL.Query().Get("recursive") == "1"
	var removeErr error
	if recursive {
		removeErr = os.RemoveAll(cleanPath)
	} else {
		removeErr = os.Remove(cleanPath)
	}
	if removeErr != nil {
		if errors.Is(removeErr, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "path not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "delete failed: "+removeErr.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "path": cleanPath})
}

// HandleWebSSHFileChunk streams bounded chunks for remote file upload/download over WS RPC.
func (h *ManageHandler) HandleWebSSHFileChunk(w http.ResponseWriter, r *http.Request) {
	if status, msg := h.authorizeWebSSHFileRPC(r); status != 0 {
		writeError(w, status, msg)
		return
	}
	switch r.Method {
	case http.MethodGet:
		h.handleWebSSHChunkRead(w, r)
	case http.MethodPost:
		h.handleWebSSHChunkWrite(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *ManageHandler) handleWebSSHChunkRead(w http.ResponseWriter, r *http.Request) {
	cleanPath, err := cleanWebSSHFilePath(r.URL.Query().Get("path"), false)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	offset, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("offset")), 10, 64)
	if err != nil || offset < 0 {
		offset = 0
	}
	limit := int64(webSSHFileMaxChunkBytes)
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if parsed, err := strconv.ParseInt(rawLimit, 10, 64); err == nil && parsed > 0 && parsed < limit {
			limit = parsed
		}
	}
	info, err := os.Stat(cleanPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "file not found")
			return
		}
		writeError(w, http.StatusBadRequest, "cannot access file: "+err.Error())
		return
	}
	if info.IsDir() {
		writeError(w, http.StatusBadRequest, "cannot download a directory directly")
		return
	}
	f, err := os.Open(cleanPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "open file: "+err.Error())
		return
	}
	defer f.Close()
	if offset > info.Size() {
		offset = info.Size()
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		writeError(w, http.StatusInternalServerError, "seek file: "+err.Error())
		return
	}
	buf := make([]byte, limit)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		writeError(w, http.StatusInternalServerError, "read file: "+err.Error())
		return
	}
	eof := offset+int64(n) >= info.Size() || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	writeJSON(w, http.StatusOK, map[string]any{
		"success":  true,
		"path":     cleanPath,
		"name":     filepath.Base(cleanPath),
		"size":     info.Size(),
		"offset":   offset,
		"eof":      eof,
		"data_b64": base64.StdEncoding.EncodeToString(buf[:n]),
	})
}

func (h *ManageHandler) handleWebSSHChunkWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path     string `json:"path"`
		Offset   int64  `json:"offset"`
		Truncate bool   `json:"truncate"`
		DataB64  string `json:"data_b64"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid file chunk payload")
		return
	}
	cleanPath, err := cleanWebSSHFilePath(req.Path, false)
	if err != nil || cleanPath == "/" {
		writeError(w, http.StatusBadRequest, "valid file path required")
		return
	}
	if req.Offset < 0 {
		writeError(w, http.StatusBadRequest, "invalid chunk offset")
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid base64 chunk")
		return
	}
	if len(data) > webSSHFileMaxChunkBytes {
		writeError(w, http.StatusBadRequest, "chunk exceeds max limit")
		return
	}
	if info, statErr := os.Stat(cleanPath); statErr == nil && info.IsDir() {
		writeError(w, http.StatusBadRequest, "target path is a directory")
		return
	}
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o755); err != nil {
		writeError(w, http.StatusInternalServerError, "create parent dir: "+err.Error())
		return
	}
	flags := os.O_CREATE | os.O_WRONLY
	if req.Offset == 0 && req.Truncate {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(cleanPath, flags, 0o644)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "open target file: "+err.Error())
		return
	}
	defer f.Close()
	written, err := f.WriteAt(data, req.Offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "write chunk: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"success":     true,
		"path":        cleanPath,
		"written":     written,
		"next_offset": req.Offset + int64(written),
	})
}
