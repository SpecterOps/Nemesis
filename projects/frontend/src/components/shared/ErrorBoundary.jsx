import React from 'react';

import { toFailure } from '@/utils/failure';

import ErrorNotice from './ErrorNotice';

/** @extends {React.Component<{ children?: React.ReactNode }, { hasError: boolean, error: Error | null }>} */
class ErrorBoundary extends React.Component {
  /** @param {{ children?: React.ReactNode }} props */
  constructor(props) {
    super(props);
    /** @type {{ hasError: boolean, error: Error | null }} */
    this.state = { hasError: false, error: null };
  }

  /** @param {Error} error */
  static getDerivedStateFromError(error) {
    return { hasError: true, error };
  }

  /**
   * @param {Error} error
   * @param {React.ErrorInfo} errorInfo
   */
  componentDidCatch(error, errorInfo) {
    // Logged here rather than with reportFailure: React's componentStack says where it broke
    console.error("This page couldn't be shown:", error, errorInfo.componentStack);
  }

  render() {
    if (this.state.hasError) {
      const failure = toFailure(this.state.error, "This page couldn't be shown");
      return (
        <div className="max-w-xl mx-auto p-8">
          <ErrorNotice variant="banner" message={failure.message} details={failure.details}>
            <button
              onClick={() => window.location.reload()}
              className="px-4 py-2 bg-blue-600 text-white rounded hover:bg-blue-700 transition-colors"
            >
              Reload Page
            </button>
          </ErrorNotice>
        </div>
      );
    }

    return this.props.children;
  }
}

export default ErrorBoundary;
