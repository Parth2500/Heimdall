import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Component, inject, resource } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { SAMPLE_API } from '../auth/auth.config';

interface Orders {
  readonly orders: readonly { readonly id: number; readonly item: string }[];
}

/** The sample API screen of U11. */
@Component({
  selector: 'demo-orders-page',
  host: { class: 'hd-stack page' },
  template: `
    <h1 class="hd-title">Orders</h1>
    <p>
      The client asked Heimdall for a token for <code>{{ api }}</code> and sent it there with a DPoP
      proof. The API checks both without a call to Heimdall for each request.
    </p>
    @if (orders.isLoading()) {
      <p role="status">Asking the API.</p>
    } @else if (orders.error(); as error) {
      <p role="alert" class="hd-problem">{{ describe(error) }}</p>
      <button class="hd-button" type="button" (click)="orders.reload()">Try again</button>
    } @else if (orders.value(); as answer) {
      <ul>
        @for (order of answer.orders; track order.id) {
          <li>{{ order.item }}</li>
        }
      </ul>
    }
  `,
})
export class OrdersPage {
  private readonly http = inject(HttpClient);
  protected readonly api = SAMPLE_API;

  protected readonly orders = resource({
    loader: () => firstValueFrom(this.http.get<Orders>(`${SAMPLE_API}/orders`)),
  });

  protected describe(error: unknown): string {
    if (error instanceof HttpErrorResponse && error.status === 0) {
      return 'The browser got no response. Start the sample API, and accept its certificate.';
    }
    if (error instanceof HttpErrorResponse) {
      return `The API answered with HTTP ${error.status}.`;
    }
    return 'The request failed.';
  }
}
