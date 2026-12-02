package routes

import (
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/devlup-labs/Ghostwire/coordination-server/routes/general"
	"github.com/gorilla/mux"
)

func CreateServer() (srv *http.Server) {
	addr := os.Getenv("GHOSTWIRE_LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8000"
	}
	srv = &http.Server{
		Handler:      createRouter(),
		Addr:         addr,
		WriteTimeout: 15 * time.Second,
		ReadTimeout:  15 * time.Second,
	}
	return
}

func createRouter() (router *mux.Router) {
	router = mux.NewRouter()

	v1subrouter := router.PathPrefix("/api/v1").Subrouter()
	v1subrouter.HandleFunc("/login", general.LoginHandler)
	v1subrouter.HandleFunc("/connect", general.ConnectHandler)
	v1subrouter.HandleFunc("/checkin", general.CheckinHandler)
	v1subrouter.HandleFunc("/peers", general.PeersHandler)
	v1subrouter.HandleFunc("/relay/heartbeat", general.RelayHeartbeatHandler)
	v1subrouter.HandleFunc("/register", general.RegisterHandler)
	v1subrouter.HandleFunc("/me", general.DashboardHandler)
	v1subrouter.HandleFunc("/devices/{deviceID}", general.RevokeDeviceHandler)
	admin := v1subrouter.PathPrefix("/admin").Subrouter()
	admin.Handle("/session", general.RequireAdmin(http.HandlerFunc(general.AdminSessionHandler)))
	admin.Handle("/overview", general.RequireAdmin(http.HandlerFunc(general.AdminOverviewHandler)))
	admin.Handle("/users", general.RequireAdmin(http.HandlerFunc(general.AdminUsersHandler)))
	admin.Handle("/users/{userID}", general.RequireAdmin(http.HandlerFunc(general.AdminUsersHandler)))
	admin.Handle("/users/{userID}/details", general.RequireAdmin(http.HandlerFunc(general.AdminUserDetailHandler)))
	admin.Handle("/users/{userID}/role", general.RequireSuperAdmin(http.HandlerFunc(general.AdminUserRoleHandler)))
	admin.Handle("/users/{userID}/sessions/revoke", general.RequireAdmin(http.HandlerFunc(general.AdminRevokeSessionsHandler)))
	admin.Handle("/devices", general.RequireAdmin(http.HandlerFunc(general.AdminDevicesHandler)))
	admin.Handle("/devices/{deviceID}", general.RequireAdmin(http.HandlerFunc(general.AdminDevicesHandler)))
	admin.Handle("/groups", general.RequireAdmin(http.HandlerFunc(general.AdminGroupsHandler)))
	admin.Handle("/groups/{groupID}", general.RequireAdmin(http.HandlerFunc(general.AdminGroupsHandler)))
	admin.Handle("/groups/{groupID}/{memberType}/{memberID}", general.RequireAdmin(http.HandlerFunc(general.AdminGroupMemberHandler)))
	admin.Handle("/policies", general.RequireAdmin(http.HandlerFunc(general.AdminPoliciesHandler)))
	admin.Handle("/policies/{policyID}", general.RequireAdmin(http.HandlerFunc(general.AdminPoliciesHandler)))
	admin.Handle("/targets", general.RequireAdmin(http.HandlerFunc(general.AdminTargetsHandler)))
	admin.Handle("/audit", general.RequireAdmin(http.HandlerFunc(general.AdminAuditHandler)))
	admin.Handle("/relays", general.RequireAdmin(http.HandlerFunc(general.AdminRelaysHandler)))
	admin.Handle("/relays/{relayID}", general.RequireAdmin(http.HandlerFunc(general.AdminRelaysHandler)))
	admin.Handle("/system", general.RequireSuperAdmin(http.HandlerFunc(general.AdminSystemHandler)))

	router.HandleFunc("/api", versionCheckHandler)
	router.HandleFunc("/", rootHandler)
	router.HandleFunc("/enroll", general.EnrollHandler)
	router.HandleFunc("/enroll/callback", general.EnrollCallback)
	router.HandleFunc("/enroll/status", general.EnrollmentStatusHandler)
	router.HandleFunc("/healthz", healthHandler)

	return
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func rootHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func versionCheckHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "ghostwire v%s API v%s", "0.0.0", "1")
}
