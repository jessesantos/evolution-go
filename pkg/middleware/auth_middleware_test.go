package auth_middleware

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/evolution-foundation/evolution-go/pkg/config"
	instance_model "github.com/evolution-foundation/evolution-go/pkg/instance/model"
	instance_service "github.com/evolution-foundation/evolution-go/pkg/instance/service"
	"github.com/gin-gonic/gin"
)

type tokenLookup struct {
	instance_service.InstanceService
}

func (tokenLookup) GetInstanceByToken(token string) (*instance_model.Instance, error) {
	if token == "fixture-only" {
		return &instance_model.Instance{Id: "owned"}, nil
	}
	return nil, errors.New("invalid test token")
}

func TestAuthBindsAdvancedSettingsToAuthenticatedInstance(t *testing.T) {
	router := gin.New()
	group := router.Group("/instance", NewMiddleware(&config.Config{}, tokenLookup{}).Auth)
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		group.Handle(method, "/:instanceId/advanced-settings", func(c *gin.Context) {
			c.Status(http.StatusNoContent)
		})
	}
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		for _, tc := range []struct {
			name, token, instance string
			want                  int
		}{
			{"owned", "fixture-only", "owned", http.StatusNoContent},
			{"another instance", "fixture-only", "another", http.StatusForbidden},
			{"missing credentials", "", "owned", http.StatusUnauthorized},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				req := httptest.NewRequest(method, "/instance/"+tc.instance+"/advanced-settings", nil)
				req.Header.Set("apikey", tc.token)
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				if response.Code != tc.want {
					t.Fatalf("status %d, want %d", response.Code, tc.want)
				}
			})
		}
	}
}
