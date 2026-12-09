package whatsmeow_service

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"

	instance_model "github.com/evolution-foundation/evolution-go/pkg/instance/model"
	instance_repository "github.com/evolution-foundation/evolution-go/pkg/instance/repository"
	"go.mau.fi/whatsmeow/types/events"
)

func TestCopiedKillChannelSurvivesCleanup(t *testing.T) {
	w := newConcurrencyService(t)
	const id = "canal-copiado"
	copied := make(chan bool, 1)
	w.killChannel[id] = copied
	defer func() {
		if failure := recover(); failure != nil {
			t.Errorf("sinalizar a geração removida causou panic: %v", failure)
		}
	}()

	if err := w.ClearInstanceCache(id, id); err != nil {
		t.Fatal(err)
	}
	<-copied
	select {
	case copied <- true:
	default:
		t.Fatal("canal antigo não aceitou sinal após a limpeza")
	}
	if signal, open := <-copied; !open || !signal {
		t.Fatal("a limpeza fechou o canal ainda referenciado por um produtor")
	}
}

func TestCleanupRetainsStopWithoutReceiver(t *testing.T) {
	w := newConcurrencyService(t)
	const id = "sinal-retido"
	kill := make(chan bool, 1)
	w.killChannel[id] = kill

	if err := w.ClearInstanceCache(id, id); err != nil {
		t.Fatal(err)
	}
	select {
	case signal, open := <-kill:
		if !open || !signal {
			t.Fatal("a limpeza precisa entregar um sinal, não fechar o canal")
		}
	default:
		t.Fatal("sinal perdido antes de o consumidor ficar pronto")
	}
	select {
	case _, open := <-kill:
		if !open {
			t.Fatal("o canal da geração foi fechado")
		}
	default:
	}
}

type lifecycleRepository struct {
	instance_repository.InstanceRepository
	updated chan bool
}

func (r *lifecycleRepository) UpdateConnected(_ string, connected bool, _ string) error {
	r.updated <- connected
	return nil
}

type lifecycleWebhook struct {
	WhatsmeowService
	calls chan struct{}
}

func (s *lifecycleWebhook) CallWebhook(_ *instance_model.Instance, _ string, _ []byte) {
	s.calls <- struct{}{}
}

func TestLoggedOutWithoutKillChannelCompletes(t *testing.T) {
	w := newConcurrencyService(t)
	const id = "logout-sem-canal"
	repository := &lifecycleRepository{updated: make(chan bool, 1)}
	webhook := &lifecycleWebhook{calls: make(chan struct{}, 4)}
	mycli := &MyClient{
		Instance: &instance_model.Instance{Id: id, Token: id, Connected: true},
		userID:   id, token: id,
		instanceRepository: repository, service: webhook,
		userInfoCache: w.userInfoCache, loggerWrapper: w.loggerWrapper, config: w.config,
	}
	w.userInfoCache.SetDefault(id, true)
	w.loggerWrapper.GetLogger(id).LogInfo("Preparando regressão de saída")

	synctest.Test(t, func(t *testing.T) {
		finished := make(chan struct{})
		go func() {
			mycli.myEventHandler(&events.LoggedOut{})
			close(finished)
		}()
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Fatal("LoggedOut bloqueou ao sinalizar um canal ausente")
		}
		if connected := <-repository.updated; connected {
			t.Fatal("LoggedOut manteve a instância conectada no repositório")
		}
		<-webhook.calls
	})
	if _, found := w.userInfoCache.Get(id); found {
		t.Fatal("LoggedOut não invalidou a sessão em cache")
	}
}

func TestCleanupConcurrentWithCopiedSenders(t *testing.T) {
	w := newConcurrencyService(t)
	const id = "produtores-concorrentes"
	copied := make(chan bool, 1)
	w.killChannel[id] = copied
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				SignalClientStop(copied)
			}
		}()
	}
	if err := w.ClearInstanceCache(id, id); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if signal, open := <-copied; !open || !signal {
		t.Fatal("limpeza concorrente perdeu o sinal de encerramento")
	}
}
