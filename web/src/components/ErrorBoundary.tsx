import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props {
  children: ReactNode;
}

interface State {
  message: string | null;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { message: null };

  static getDerivedStateFromError(error: unknown): State {
    const message = error instanceof Error ? error.message : String(error);
    return { message };
  }

  componentDidCatch(error: unknown, info: ErrorInfo): void {
    // The browser console is the only sink available in the static build.
    console.error("console crashed", error, info.componentStack);
  }

  private handleReload = (): void => {
    window.location.reload();
  };

  render(): ReactNode {
    if (this.state.message !== null) {
      return (
        <div className="crash">
          <h1>The console hit an unexpected error</h1>
          <p className="crash-message">{this.state.message}</p>
          <p>
            The scan data is still on the server. Reload the page to reconnect, or inspect the
            report with the CLI.
          </p>
          <button type="button" className="button primary" onClick={this.handleReload}>
            Reload console
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
