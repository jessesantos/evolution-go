package whatsmeow_service

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/evolution-foundation/evolution-go/pkg/config"
	instance_model "github.com/evolution-foundation/evolution-go/pkg/instance/model"
	instance_repository "github.com/evolution-foundation/evolution-go/pkg/instance/repository"
	logger_wrapper "github.com/evolution-foundation/evolution-go/pkg/logger"
	"github.com/patrickmn/go-cache"
	"go.mau.fi/whatsmeow"
)

type concurrencyInstanceRepository struct {
	instance_repository.InstanceRepository
	get func(string) (*instance_model.Instance, error)
}

func (r *concurrencyInstanceRepository) GetInstanceByID(id string) (*instance_model.Instance, error) {
	return r.get(id)
}

func newConcurrencyService(t *testing.T) *whatsmeowService {
	t.Helper()
	cfg := &config.Config{LogDirectory: t.TempDir(), LogMaxSize: 1}
	return &whatsmeowService{
		config:          cfg,
		killChannel:     make(map[string]chan bool),
		clientPointer:   make(map[string]*whatsmeow.Client),
		myClientPointer: make(map[string]*MyClient),
		userInfoCache:   cache.New(cache.NoExpiration, 0),
		loggerWrapper:   logger_wrapper.NewLoggerManager(cfg),
	}
}

func TestClientMapsConcurrentCleanup(t *testing.T) {
	for _, mapName := range []string{"clientPointer", "myClientPointer", "killChannel"} {
		t.Run(mapName, func(t *testing.T) {
			w := newConcurrencyService(t)
			const workers = 32
			for n := range workers {
				id := fmt.Sprintf("instancia-teste-%d", n)
				switch mapName {
				case "clientPointer":
					w.clientPointer[id] = &whatsmeow.Client{}
				case "myClientPointer":
					w.myClientPointer[id] = &MyClient{}
				case "killChannel":
					w.killChannel[id] = make(chan bool, 1)
				}
				w.userInfoCache.Set(id, true, cache.NoExpiration)
				log := w.loggerWrapper.GetLogger(id)
				t.Cleanup(func() { _ = log.Close() })
			}

			start := make(chan struct{})
			var wg sync.WaitGroup
			for n := range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					id := fmt.Sprintf("instancia-teste-%d", n)
					if err := w.ClearInstanceCache(id, id); err != nil {
						t.Errorf("falha ao limpar instância sintética: %v", err)
					}
				}()
			}
			close(start)
			wg.Wait()

			for n := range workers {
				id := fmt.Sprintf("instancia-teste-%d", n)
				if _, found := w.userInfoCache.Get(id); found {
					t.Errorf("cache continuou disponível após a limpeza de %s", id)
				}
				if err := w.ConfirmPasskey(id); err == nil {
					t.Errorf("cliente removido ainda permite confirmar passkey em %s", id)
				}
			}
		})
	}
}

func TestReconnectClientSerializesSameInstance(t *testing.T) {
	w := newConcurrencyService(t)
	log := w.loggerWrapper.GetLogger("instancia-teste")
	log.LogInfo("Preparando regressão de reconexão sintética")
	t.Cleanup(func() { _ = log.Close() })

	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{}, 8)
		release := make(chan struct{})
		var lookups atomic.Int32
		w.instanceRepository = &concurrencyInstanceRepository{get: func(string) (*instance_model.Instance, error) {
			lookups.Add(1)
			entered <- struct{}{}
			<-release
			return nil, errors.New("instância sintética indisponível")
		}}
		results := make(chan error, 2)
		go func() { results <- w.ReconnectClient("instancia-teste") }()
		<-entered
		go func() { results <- w.ReconnectClient("instancia-teste") }()
		synctest.Wait()
		if got := lookups.Load(); got != 1 {
			t.Errorf("reconexões da mesma instância se sobrepuseram: %d consultas antes de liberar a primeira", got)
		}

		close(release)
		for range 2 {
			if err := <-results; err == nil {
				t.Error("reconexão ocultou erro do repositório")
			}
		}
		if err := w.ReconnectClient("instancia-teste"); err == nil {
			t.Error("nova tentativa ocultou erro do repositório")
		}
	})
}

func TestReconnectClientKeepsInstancesIndependent(t *testing.T) {
	w := newConcurrencyService(t)
	for _, id := range []string{"instancia-a", "instancia-b"} {
		log := w.loggerWrapper.GetLogger(id)
		log.LogInfo("Preparando regressão de reconexão sintética")
		t.Cleanup(func() { _ = log.Close() })
	}

	synctest.Test(t, func(t *testing.T) {
		entered := make(chan string, 4)
		release := make(chan struct{})
		w.instanceRepository = &concurrencyInstanceRepository{get: func(id string) (*instance_model.Instance, error) {
			entered <- id
			<-release
			return nil, errors.New("instância sintética indisponível")
		}}
		results := make(chan error, 2)
		go func() { results <- w.ReconnectClient("instancia-a") }()
		<-entered
		go func() { results <- w.ReconnectClient("instancia-b") }()
		synctest.Wait()
		select {
		case id := <-entered:
			if id != "instancia-b" {
				t.Errorf("instância inesperada: %s", id)
			}
		default:
			t.Error("a reconexão de outra instância ficou bloqueada")
		}

		close(release)
		for range 2 {
			if err := <-results; err == nil {
				t.Error("reconexão ocultou erro do repositório")
			}
		}
	})
}

func TestReconnectClientHandlesNilRuntimePointers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client *whatsmeow.Client
		mycli  *MyClient
	}{
		{name: "MyClient", client: &whatsmeow.Client{}},
		{name: "Client", mycli: &MyClient{eventHandlerID: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newConcurrencyService(t)
			w.clientPointer["instancia-teste"] = tc.client
			w.myClientPointer["instancia-teste"] = tc.mycli
			w.killChannel["instancia-teste"] = nil
			w.instanceRepository = &concurrencyInstanceRepository{get: func(string) (*instance_model.Instance, error) {
				return nil, errors.New("instância sintética indisponível")
			}}
			log := w.loggerWrapper.GetLogger("instancia-teste")
			t.Cleanup(func() { _ = log.Close() })

			if err := w.ReconnectClient("instancia-teste"); err == nil {
				t.Error("reconexão ocultou erro do repositório após limpar ponteiros nulos")
			}
		})
	}
}
