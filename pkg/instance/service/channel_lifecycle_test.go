package instance_service

import (
	"errors"
	"testing"

	"github.com/evolution-foundation/evolution-go/pkg/config"
	instance_model "github.com/evolution-foundation/evolution-go/pkg/instance/model"
	logger_wrapper "github.com/evolution-foundation/evolution-go/pkg/logger"
	whatsmeow_service "github.com/evolution-foundation/evolution-go/pkg/whatsmeow/service"
	"go.mau.fi/whatsmeow"
)

type lifecycleWhatsmeow struct {
	whatsmeow_service.WhatsmeowService
	forceUpdateErr error
	startErr       error
}

func (w *lifecycleWhatsmeow) ForceUpdateJid(string, string) error { return w.forceUpdateErr }
func (w *lifecycleWhatsmeow) StartInstance(string) error          { return w.startErr }

func TestForceReconnectWithoutRuntimeClientReturnsDependencyError(t *testing.T) {
	want := errors.New("sessão não encontrada no repositório")
	i := instances{clientPointer: make(map[string]*whatsmeow.Client), whatsmeowService: &lifecycleWhatsmeow{forceUpdateErr: want}}
	if err := i.ForceReconnect("sem-cliente", ""); !errors.Is(err, want) {
		t.Fatalf("reconexão sem cliente ocultou erro real: %v", err)
	}
}

func TestDisconnectWithoutRuntimeClientReturnsError(t *testing.T) {
	cfg := &config.Config{LogDirectory: t.TempDir(), LogMaxSize: 1}
	i := instances{
		clientPointer:    make(map[string]*whatsmeow.Client),
		whatsmeowService: &lifecycleWhatsmeow{startErr: errors.New("sessão inexistente")},
		loggerWrapper:    logger_wrapper.NewLoggerManager(cfg),
	}
	instance := &instance_model.Instance{Id: "sem-cliente"}
	if got, err := i.Disconnect(instance); err == nil || got != instance {
		t.Fatalf("desconexão sem sessão deveria retornar erro e preservar instância: %v", err)
	}
}

func TestDisconnectSignalWithoutChannelDoesNotBlock(t *testing.T) {
	whatsmeow_service.SignalClientStop(nil)
	kill := make(chan bool, 1)
	whatsmeow_service.SignalClientStop(kill)
	if signal := <-kill; !signal {
		t.Fatal("sinalizador não continuou operando após canal ausente")
	}
}
