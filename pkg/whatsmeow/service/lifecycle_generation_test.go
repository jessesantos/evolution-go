package whatsmeow_service

import (
	"testing"
	"testing/synctest"

	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/store"
)

func TestGenerationStopBeforeReceiver(t *testing.T) {
	w := newConcurrencyService(t)
	kill, created := CreateClientGeneration("nova-geracao", w.killChannel)
	if !created {
		t.Fatal("primeira geração não foi criada")
	}
	SignalClientStop(kill)
	SignalClientStop(kill)
	select {
	case signal := <-kill:
		if !signal {
			t.Fatal("sinal inválido")
		}
	default:
		t.Fatal("sinal anterior ao consumidor foi perdido")
	}
}

func TestOldGenerationCannotConsumeOrDeleteReplacement(t *testing.T) {
	w := newConcurrencyService(t)
	const id = "geracoes-isoladas"
	oldClient := whatsmeow.NewClient(&store.Device{}, nil)
	newClient := whatsmeow.NewClient(&store.Device{}, nil)

	synctest.Test(t, func(t *testing.T) {
		oldKill := make(chan bool, 1)
		newKill := make(chan bool, 1)
		w.killChannel[id] = oldKill
		w.clientPointer[id] = oldClient
		ClientMapsMu.Lock()
		w.killChannel[id] = newKill
		w.clientPointer[id] = newClient
		ClientMapsMu.Unlock()
		newKill <- true
		finished := make(chan bool, 1)
		go func() { finished <- w.waitForClientStop(id, oldClient, oldKill) }()
		synctest.Wait()
		select {
		case <-finished:
			t.Fatal("consumidor antigo recebeu o sinal da geração nova")
		default:
		}

		oldKill <- true
		if current := <-finished; current {
			t.Fatal("a geração antiga foi considerada dona da substituta")
		}
		if client := w.clientPointer[id]; client != newClient {
			t.Fatal("cleanup antigo removeu o cliente novo")
		}
		select {
		case <-newKill:
		default:
			t.Fatal("consumidor antigo roubou o sinal da geração nova")
		}
	})
}

func TestCurrentGenerationStopsAndReleasesRuntime(t *testing.T) {
	w := newConcurrencyService(t)
	const id = "encerramento-atual"
	kill := make(chan bool, 1)
	client := whatsmeow.NewClient(&store.Device{}, nil)
	w.killChannel[id] = kill
	w.clientPointer[id] = client
	w.myClientPointer[id] = &MyClient{}
	kill <- true

	if !w.waitForClientStop(id, client, kill) {
		t.Fatal("a geração atual não concluiu o encerramento")
	}
	if _, found := w.killChannel[id]; found {
		t.Fatal("a geração encerrada continuou registrada")
	}
	if _, found := w.clientPointer[id]; found {
		t.Fatal("cliente encerrado continuou disponível")
	}
	if _, found := w.myClientPointer[id]; found {
		t.Fatal("handler encerrado continuou disponível")
	}
}

func TestPresenceDoesNotConsumeClientStop(t *testing.T) {
	w := newConcurrencyService(t)
	w.loggerWrapper.GetLogger("presenca-isolada").LogInfo("Preparando regressão de presença")

	synctest.Test(t, func(t *testing.T) {
		kill := make(chan bool, 1)
		done := make(chan struct{})
		mycli := &MyClient{userID: "presenca-isolada", killChan: kill, done: done, loggerWrapper: w.loggerWrapper}
		finished := make(chan struct{})
		go func() {
			schedulePresenceUpdates(mycli)
			close(finished)
		}()
		kill <- true
		synctest.Wait()
		select {
		case <-finished:
			t.Fatal("presença consumiu o encerramento destinado ao cliente")
		default:
		}
		close(done)
		<-finished
		if signal := <-kill; !signal {
			t.Fatal("presença alterou o sinal de encerramento")
		}
	})
}
