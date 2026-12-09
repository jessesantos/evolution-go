package send_service

import (
	"testing"

	"github.com/evolution-foundation/evolution-go/pkg/config"
	instance_model "github.com/evolution-foundation/evolution-go/pkg/instance/model"
	logger_wrapper "github.com/evolution-foundation/evolution-go/pkg/logger"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waE2E"
)

func TestSendMessageWithoutRuntimeClientReturnsError(t *testing.T) {
	cfg := &config.Config{LogDirectory: t.TempDir(), LogMaxSize: 1}
	s := &sendService{clientPointer: make(map[string]*whatsmeow.Client), config: cfg, loggerWrapper: logger_wrapper.NewLoggerManager(cfg)}
	message, err := s.SendMessage(
		&instance_model.Instance{Id: "sessao-removida"},
		&waE2E.Message{ExtendedTextMessage: &waE2E.ExtendedTextMessage{}},
		"ExtendedTextMessage", &SendDataStruct{Number: "5511999999999@s.whatsapp.net"},
	)
	if err == nil || message != nil {
		t.Fatalf("envio sem sessão não retornou erro: mensagem=%v erro=%v", message, err)
	}
}
